package web

import (
	"html/template"
	"net/http"
	"time"
)

// pageCSS is the pages' stylesheet. It is served as a file, as the Content-Security-Policy refuses an inline
// style and 'unsafe-inline' is not added.
const pageCSS = `:root{--bg:#d9dee4;--card:#fff;--fg:#1b232b;--mut:#515d69;--line:#bfc7d0;--acc:#0f5fb8;--onacc:#fff;--err:#b3261e;--mark:#1d2833;color-scheme:light dark}
@media (prefers-color-scheme:dark){:root{--bg:#0c1014;--card:#171c22;--fg:#e4e9ee;--mut:#a4b0bc;--line:#38424d;--acc:#62aef5;--onacc:#0c1014;--err:#ff8d84;--mark:#e8ecef}}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{box-sizing:border-box;max-width:25rem;margin:clamp(16px,12vh,120px) auto 24px;padding:28px 28px 24px;background:var(--card);border:1px solid var(--line);border-radius:10px;box-shadow:0 1px 3px rgba(0,0,0,.16),0 4px 14px rgba(0,0,0,.1)}
@media (max-width:480px){main{margin:24px 16px;padding:20px 16px 16px}}
.mark{display:block;margin:0 auto 12px}.mark rect{fill:var(--mark)}
h1{font-size:1.5rem;line-height:1.25;text-align:center;margin:0 0 12px;overflow-wrap:anywhere}label{display:block;margin:1rem 0 .25rem}
input{width:100%;box-sizing:border-box;min-height:40px;padding:.5rem .75rem;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg);font:inherit}
input:focus-visible,button:focus-visible,a:focus-visible{outline:2px solid var(--acc);outline-offset:2px}
button{width:100%;min-height:40px;margin-top:1rem;padding:.5rem 1rem;border:0;border-radius:6px;background:var(--acc);color:var(--onacc);font:inherit;cursor:pointer}
a{color:var(--acc)}
.err{color:var(--err)}.note{color:var(--mut)}.banner{border:1px solid var(--line);border-radius:6px;padding:.5rem;white-space:pre-wrap}
dl{display:grid;grid-template-columns:max-content 1fr;gap:.25rem 1rem}dt{color:var(--mut)}code{word-break:break-all}
`

// The pages without script: a login form, the second-factor and enrolment pages, and a signed-in page that
// links to the web interface, or says it is not here yet when the bundle is only its placeholder. They need no
// script. Every value goes through
// html/template, so the login banner and names are escaped.
var pageTmpl = template.Must(template.New("pages").Parse(`
{{define "head"}}<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="icon" href="/favicon-32.png" type="image/png" sizes="32x32">
<link rel="alternate icon" href="/favicon.ico" sizes="any"><link rel="apple-touch-icon" href="/apple-touch-icon.png">
<meta name="theme-color" content="#d9dee4" media="(prefers-color-scheme: light)"><meta name="theme-color" content="#0c1014" media="(prefers-color-scheme: dark)">
<link rel="stylesheet" href="/page.css"></head><body><main>{{template "mark"}}{{end}}
{{define "mark"}}<svg class="mark" viewBox="0 0 64 64" width="64" height="64" role="img" aria-label="Flintwall"><mask id="m" maskUnits="userSpaceOnUse" x="0" y="0" width="64" height="64"><polygon points="22.0,3.0 47.0,8.0 59.5,30.0 52.0,56.0 24.5,61.0 7.0,44.0 4.5,18.0" fill="#fff"/><path d="M2 22.5 L62 22.5 M2 41.5 L62 41.5 M30.8 2.0 L32.0 23.5 M19.5 21.5 L20.8 42.5 M43.2 21.5 L44.5 42.5 M32.0 40.5 L33.2 62.0" stroke="#000" stroke-width="3"/></mask><rect width="64" height="64" mask="url(#m)"/></svg>{{end}}
{{define "foot"}}</main></body></html>{{end}}

{{define "login"}}{{template "head" .}}<h1>{{.Box}}</h1>
{{if .Banner}}<p class="banner">{{.Banner}}</p>{{end}}
{{if .Message}}<p class="{{.Class}}" role="alert">{{.Message}}</p>{{end}}
<form method="post" action="/login">
<label for="name">User name</label><input id="name" name="name" autocomplete="username" autofocus required maxlength="64">
<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required maxlength="1024">
<button type="submit">Log in</button></form>{{template "foot"}}{{end}}

{{define "second"}}{{template "head" .}}<h1>Verification code</h1>
{{if .Message}}<p class="{{.Class}}" role="alert">{{.Message}}</p>{{end}}
<p class="note">{{.User}}, enter the code from your authenticator app, or one of your recovery codes.</p>
<form method="post" action="/second-factor">
<label for="code">Code</label><input id="code" name="code" autocomplete="one-time-code" inputmode="numeric" autofocus required maxlength="32">
<input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit">Verify</button></form>
{{template "logout" .}}{{template "foot"}}{{end}}

{{define "enrol"}}{{template "head" .}}<h1>Set up a second factor</h1>
{{if .Message}}<p class="{{.Class}}" role="alert">{{.Message}}</p>{{end}}
{{if .Secret}}<p class="note">Add this to your authenticator app, then enter the code it shows. It is shown once.</p>
<dl><dt>Secret</dt><dd><code>{{.Secret}}</code></dd><dt>Address</dt><dd><code>{{.URI}}</code></dd></dl>
<form method="post" action="/confirm"><label for="code">Code</label><input id="code" name="code" autocomplete="one-time-code" inputmode="numeric" required maxlength="16">
<input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit">Confirm</button></form>
{{else}}<p class="note">{{.User}}, this account must have a second factor before anything else.</p>
<form method="post" action="/enrol"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit">Start</button></form>{{end}}
{{template "logout" .}}{{template "foot"}}{{end}}

{{define "codes"}}{{template "head" .}}<h1>Recovery codes</h1>
<p class="note">Each works once if you lose the app. They are shown only now: keep them somewhere safe.</p>
<ul>{{range .Codes}}<li><code>{{.}}</code></li>{{end}}</ul>
<p><a href="/">Continue</a></p>{{template "foot"}}{{end}}

{{define "home"}}{{template "head" .}}<h1>{{.Box}}</h1>
{{if .UI}}<p>You are signed in. <a href="/">Open the web interface</a>.</p>{{else}}<p>The web interface is not part of this release yet. You are signed in, and the command line over SSH or the console does everything it will.</p>{{end}}
<dl><dt>User</dt><dd>{{.User}}</dd><dt>From</dt><dd>{{.Source}}</dd><dt>Signed in</dt><dd>{{.Started}}</dd><dt>Ends</dt><dd>{{.Expires}}</dd></dl>
{{template "logout" .}}{{template "foot"}}{{end}}

{{define "logout"}}<form method="post" action="/logout"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit">Log out</button></form>{{end}}

{{define "plain"}}{{template "head" .}}<h1>{{.Title}}</h1><p>{{.Message}}</p>{{template "foot"}}{{end}}
`))

// pageData is every field any page uses.
type pageData struct {
	Title, Box, Banner, Message, Class string
	User, Source, CSRF                 string
	Started, Expires                   string
	Secret, URI                        string
	Codes                              []string
	// UI says the web interface is served, so the signed-in page links to it.
	UI bool
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func render(w http.ResponseWriter, status int, name string, d pageData) {
	if d.Title == "" {
		d.Title = d.Box
	}
	if d.Title == "" {
		d.Title = "Flintwall"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = pageTmpl.ExecuteTemplate(w, name, d)
}
