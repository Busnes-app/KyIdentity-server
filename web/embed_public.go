//go:build !kyhosted

package web

import "embed"

// The public build embeds the Ky web app; a kyhosted build embeds Krotri (embed_hosted.go).
//
//go:embed dist/*
var distFS embed.FS

const distDir = "dist"
