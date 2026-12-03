package opaque

import bopaque "github.com/bytemare/opaque"

// Client is the client side of OPAQUE in Go, for tests and server-side harnesses. The
// browser Worker and native apps are the production clients. The password stays here.
type Client struct {
	// KSF is the client's Argon2id setting. The zero value uses Version's KSF. The server
	// never runs or checks the KSF, so tests may pass a cheap one.
	KSF struct{ MemoryKiB, Time, Threads uint32 }
}

func (c Client) options() *bopaque.ClientOptions {
	k := c.KSF
	if k.MemoryKiB == 0 {
		k = KSF
	}
	return &bopaque.ClientOptions{
		KSFParameters: []uint64{uint64(k.Time), uint64(k.MemoryKiB), uint64(k.Threads)},
		KSFSalt:       make([]byte, 16),
		KSFLength:     64,
	}
}

// Register sends the registration request through exchange and returns the record to send
// to register/finish.
func (c Client) Register(password []byte, exchange func(request []byte) (response []byte, err error)) ([]byte, error) {
	cl, err := Config().Client()
	if err != nil {
		return nil, err
	}
	req, err := cl.RegistrationInit(password)
	if err != nil {
		return nil, err
	}
	respB, err := exchange(req.Serialize())
	if err != nil {
		return nil, err
	}
	resp, err := cl.Deserialize.RegistrationResponse(respB)
	if err != nil {
		return nil, ErrInput
	}
	rec, _, err := cl.RegistrationFinalize(resp, nil, nil, c.options())
	if err != nil {
		return nil, ErrInput
	}
	return rec.Serialize(), nil
}

// Login sends KE1 through start and returns KE3 for login/finish. ErrAuth means the
// envelope did not open: a wrong password or an unknown account.
func (c Client) Login(password []byte, start func(ke1 []byte) (ke2 []byte, err error)) ([]byte, error) {
	cl, err := Config().Client()
	if err != nil {
		return nil, err
	}
	ke1, err := cl.GenerateKE1(password)
	if err != nil {
		return nil, err
	}
	ke2B, err := start(ke1.Serialize())
	if err != nil {
		return nil, err
	}
	ke2, err := cl.Deserialize.KE2(ke2B)
	if err != nil {
		return nil, ErrInput
	}
	ke3, _, _, err := cl.GenerateKE3(ke2, nil, nil, c.options())
	if err != nil {
		return nil, ErrAuth
	}
	return ke3.Serialize(), nil
}
