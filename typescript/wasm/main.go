package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"syscall/js"

	"github.com/flynn/noise"
)

func input(value js.Value) []byte {
	b := make([]byte, value.Length())
	js.CopyBytesToGo(b, value)
	return b
}

func create(_ js.Value, args []js.Value) any {
	key, err := noise.DH25519.GenerateKeypair(bytes.NewReader(input(args[0])))
	if err != nil {
		return nil
	}
	initiator := args[1].Bool()
	config := noise.Config{
		CipherSuite: noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s),
		Pattern:     noise.HandshakeIK, Initiator: initiator, StaticKeypair: key, Prologue: input(args[2]),
	}
	if initiator {
		config.PeerStatic = input(args[3])
	}
	if psk := input(args[4]); len(psk) != 0 {
		config.PresharedKey, config.PresharedKeyPlacement = psk, 2
	}
	ephemeral := input(args[5])
	if len(ephemeral) == 0 {
		ephemeral = make([]byte, 32)
		rand.Read(ephemeral)
	}
	start := func() (*noise.HandshakeState, error) {
		config.Random = bytes.NewReader(ephemeral)
		return noise.NewHandshakeState(config)
	}
	handshake, err := start()
	if err != nil {
		return nil
	}
	local := key.Public
	var peer []byte
	var send, receive *noise.CipherState
	var call js.Func
	call = js.FuncOf(func(_ js.Value, args []js.Value) any {
		var out []byte
		var err error
		switch args[0].String() {
		case "read", "write":
			if handshake == nil {
				return nil
			}
			if args[0].String() == "read" {
				out, send, receive, err = handshake.ReadMessage(nil, input(args[1]))
				if err != nil && initiator {
					// A failed key exchange leaves the state half mixed. The same
					// ephemeral key rebuilds it, so a forged reply costs nothing.
					if handshake, _ = start(); handshake != nil {
						handshake.WriteMessage(nil, nil)
					}
				}
			} else {
				out, send, receive, err = handshake.WriteMessage(nil, nil)
			}
			if send != nil {
				if !initiator {
					send, receive = receive, send
				}
				peer, handshake = handshake.PeerStatic(), nil
				clear(ephemeral) // Keeping it would undo forward secrecy.
			}
		case "peer":
			out = peer
		case "local":
			out = local
		case "seal":
			out, err = send.Encrypt(nil, nil, input(args[1]))
		case "open":
			out, err = receive.Decrypt(nil, nil, input(args[1]))
		case "openAt":
			frame := input(args[1])
			if len(frame) < 24 || receive == nil {
				return nil
			}
			prior := receive.Nonce()
			receive.SetNonce(binary.BigEndian.Uint64(frame))
			out, err = receive.Decrypt(nil, nil, frame[8:])
			receive.SetNonce(prior)
		case "close":
			call.Release()
		}
		if err != nil {
			return nil
		}
		result := js.Global().Get("Uint8Array").New(len(out))
		js.CopyBytesToJS(result, out)
		return result
	})
	return call
}

func main() {
	js.Global().Call("registerRelayNoise", js.FuncOf(create))
	select {}
}
