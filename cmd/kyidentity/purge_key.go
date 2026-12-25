package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/purgeorder"
)

const purgeKeyUsage = `usage:
  kyidentity purge-key new --id N --cell CELL --out FILE
  kyidentity purge-key public --file FILE
new makes the key with which KyIdentity signs erasures for one KyPost cell and never replaces a file.
Both print the public line for: kypost-server shared-v2 provision --purge-verify-keys
`

// runPurgeKey is the only code that makes a purge key. It needs no configuration and no
// database, so it can run away from the server.
func runPurgeKey(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(purgeKeyUsage)
	}
	fs := flag.NewFlagSet("purge-key "+args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	id := fs.Int("id", 0, "")
	cell := fs.String("cell", "", "")
	path := fs.String("out", "", "")
	file := fs.String("file", "", "")
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		return errors.New(purgeKeyUsage)
	}
	switch {
	case args[0] == "new" && *path != "" && *file == "":
		if *id < 1 || *id > 32767 {
			return errors.New("--id must be 1 to 32767")
		}
		line, _, err := purgeorder.NewKey(int16(*id), *cell)
		if err != nil {
			return err
		}
		if err := crypto.CreateKeyFile(*path, []byte(line)); err != nil {
			return err
		}
		*file = *path
	case args[0] == "public" && *file != "" && *path == "":
	default:
		return errors.New(purgeKeyUsage)
	}
	keys, err := purgeorder.Load(*file)
	if err != nil {
		return err
	}
	for _, k := range keys.Public() {
		if _, err := fmt.Fprintln(out, k.Line()); err != nil {
			return err
		}
	}
	return nil
}
