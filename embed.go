package main

import "embed"

//go:embed all:templates
var EmbedTemplates embed.FS

//go:embed all:static
var EmbedStatic embed.FS

//go:embed all:web/dist
var EmbedWebDist embed.FS
