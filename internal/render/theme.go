package render

import (
	"embed"
	"html/template"
)

// The theme is shared by every Status Labs app: theme.css holds the tokens,
// dark by default, and theme.js switches to light when the reader picks it.

//go:embed theme.css
var themeCSS string

//go:embed fonts.css
var fontsCSS string

//go:embed theme.js
var themeJS string

// Fonts holds the web fonts that ServerCSS links to, as fonts/*.woff2.
//
//go:embed fonts/*.woff2
var Fonts embed.FS

// BaseCSS is the shared stylesheet (design tokens, layout, prose, code). On
// its own it makes no requests, so local previews can use it.
func BaseCSS() template.CSS { return template.CSS(themeCSS + styleCSS) }

// ServerCSS is BaseCSS plus the web fonts, for pages the server sends.
func ServerCSS() template.CSS { return template.CSS(fontsCSS) + BaseCSS() }

// ThemeJS applies the saved theme and runs the picker. It goes in <head>,
// after the stylesheet.
func ThemeJS() template.JS { return template.JS(themeJS) }

// ThemePicker is the Dark / Light control. ThemeJS shows it.
func ThemePicker() template.HTML {
	return `<div class="theme" role="group" aria-label="Theme" hidden>` +
		`<button type="button" data-set-theme="dark" aria-pressed="true">Dark</button>` +
		`<button type="button" data-set-theme="light" aria-pressed="false">Light</button></div>`
}
