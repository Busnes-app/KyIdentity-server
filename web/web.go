package web

import "io/fs"

// FS returns the embedded web app: Ky in a public build, Krotri in the hosted one.
func FS() (fs.FS, error) {
	return fs.Sub(distFS, distDir)
}
