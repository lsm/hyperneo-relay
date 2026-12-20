use snow::{Builder, Error, HandshakeState, TransportState};
use std::{ptr, slice};

enum State {
    Handshake(HandshakeState),
    Transport(TransportState),
}

pub struct RelayNoise(Option<State>);

fn initialize(
    key: &[u8],
    peer: Option<&[u8]>,
    psk: Option<&[u8; 32]>,
    ephemeral: Option<&[u8]>,
    prologue: &[u8],
) -> Result<HandshakeState, Error> {
    let pattern = if psk.is_some() {
        "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
    } else {
        "Noise_IK_25519_ChaChaPoly_BLAKE2s"
    };
    let mut builder = Builder::new(pattern.parse()?)
        .local_private_key(key)?
        .prologue(prologue)?;
    if let Some(psk) = psk {
        builder = builder.psk(2, psk)?;
    }
    if let Some(ephemeral) = ephemeral {
        builder = builder.fixed_ephemeral_key_for_testing_only(ephemeral);
    }
    match peer {
        Some(key) => builder.remote_public_key(key)?.build_initiator(),
        None => builder.build_responder(),
    }
}

// Swift owns the input buffers for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn relay_noise_create(
    key: *const [u8; 32],
    peer: *const [u8; 32],
    psk: *const [u8; 32],
    ephemeral: *const [u8; 32],
    prologue: *const u8,
    prologue_len: usize,
) -> *mut RelayNoise {
    let (Some(key), Some(prologue)) = (unsafe { key.as_ref() }, unsafe {
        input(prologue, prologue_len)
    }) else {
        return ptr::null_mut();
    };
    let (peer, psk, ephemeral) = unsafe { (peer.as_ref(), psk.as_ref(), ephemeral.as_ref()) };
    match initialize(
        key,
        peer.map(<[_; 32]>::as_slice),
        psk,
        ephemeral.map(<[_; 32]>::as_slice),
        prologue,
    ) {
        Ok(state) => Box::into_raw(Box::new(RelayNoise(Some(State::Handshake(state))))),
        Err(_) => ptr::null_mut(),
    }
}

unsafe fn input<'a>(data: *const u8, size: usize) -> Option<&'a [u8]> {
    match size {
        0 => Some(&[]),
        1..=65_535 if !data.is_null() => Some(unsafe { slice::from_raw_parts(data, size) }),
        _ => None,
    }
}

impl RelayNoise {
    fn run(&mut self, operation: u32, input: &[u8], output: &mut [u8]) -> Result<usize, Error> {
        if operation == 5 {
            let Some(State::Transport(noise)) = &mut self.0 else {
                return Err(Error::Input);
            };
            let counter = input
                .get(..8)
                .ok_or(Error::Input)?
                .try_into()
                .map_err(|_| Error::Input)?;
            let prior = noise.receiving_nonce();
            noise.set_receiving_nonce(u64::from_be_bytes(counter));
            let result = noise.read_message(&input[8..], output);
            noise.set_receiving_nonce(prior);
            return result;
        }
        let length = match (self.0.as_mut().ok_or(Error::Input)?, operation) {
            (State::Handshake(noise), 0) => noise.write_message(&[], output)?,
            (State::Handshake(noise), 1) => noise.read_message(input, output)?,
            (State::Transport(noise), 2) => {
                let peer = noise.get_remote_static().ok_or(Error::Input)?;
                output
                    .get_mut(..peer.len())
                    .ok_or(Error::Input)?
                    .copy_from_slice(peer);
                peer.len()
            }
            (State::Transport(noise), 3) => noise.write_message(input, output)?,
            (State::Transport(noise), 4) => noise.read_message(input, output)?,
            _ => return Err(Error::Input),
        };
        self.0 = match self.0.take() {
            Some(State::Handshake(noise)) if noise.is_handshake_finished() => {
                Some(State::Transport(noise.into_transport_mode()?))
            }
            state => state,
        };
        Ok(length)
    }
}

// Swift supplies a live handle and nonoverlapping input and output buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn relay_noise_run(
    handle: *mut RelayNoise,
    operation: u32,
    bytes: *const u8,
    size: usize,
    out: *mut u8,
    capacity: usize,
) -> i32 {
    let (Some(handle), Some(bytes)) = (unsafe { handle.as_mut() }, unsafe { input(bytes, size) })
    else {
        return -1;
    };
    let output = match capacity {
        0 => &mut [],
        1..=65_535 if !out.is_null() => unsafe { slice::from_raw_parts_mut(out, capacity) },
        _ => return -1,
    };
    handle
        .run(operation, bytes, output)
        .map_or(-1, |length| length as i32)
}

// Each successful create is released exactly once by the Swift owner.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn relay_noise_free(handle: *mut RelayNoise) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle) });
    }
}
