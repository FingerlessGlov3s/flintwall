# Break checks for M8 step 1, the web interface's foundation: the JSON login and its
# refusals, the login facts at /login-info, the signed-in page's link to the interface, and the repo checks that
# the committed bundle is built from the sources. Run with MUTATIONS=m8ui perl test/lab/mutate.pl. All run as unit
# tests, so no VM is needed. The interface's own code is checked by its unit tests (cd ui; npx vitest run) and the
# browser tour; their break checks are made by hand.
[
 { name => "a JSON login is answered as the form is", file => "internal/web/server.go", unit => "./internal/web",
   from => 'asJSON := strings.HasPrefix(r.Header.Get("Content-Type"), "application/json")', to => 'asJSON := false && strings.HasPrefix(r.Header.Get("Content-Type"), "application/json")',
   test => 'TestLoginAnswersJSON' },
 { name => "a name no user could have is told so", file => "internal/web/server.go", unit => "./internal/web",
   from => "!userNameShaped(name) || len(password) > maxPassword {\n\t\ts.Rate.Fail(key)\n\t\trefuse(http.StatusUnauthorized, \"failed\", \"Login failed.\")",
   to => "!userNameShaped(name) || len(password) > maxPassword {\n\t\ts.Rate.Fail(key)\n\t\trefuse(http.StatusUnauthorized, \"failed\", \"No such user.\")",
   test => 'TestLoginAnswersJSON' },
 { name => "a good JSON login sets no cookie", file => "internal/web/server.go", unit => "./internal/web",
   from => "\thttp.SetCookie(w, SessionCookie(res.Token))\n\tif asJSON {", to => "\tif !asJSON {\n\t\thttp.SetCookie(w, SessionCookie(res.Token))\n\t}\n\tif asJSON {",
   test => 'TestLoginAnswersJSON' },
 { name => "the core being down at login is a failed password", file => "internal/web/server.go", unit => "./internal/web",
   from => 'refuse(http.StatusServiceUnavailable, "core-down",', to => 'refuse(http.StatusUnauthorized, "failed",',
   test => 'TestLoginAnswersJSON' },
 { name => "the bundle answers /login-info", file => "internal/web/bundle.go", unit => "./internal/web",
   from => ', "/login-info": true}', to => '}',
   test => 'TestLoginInfo' },
 { name => "/login-info says the core is up when it is down", file => "internal/web/server.go", unit => "./internal/web",
   from => "\t\tcore = \"down\"\n", to => "\t\tcore = \"up\"\n",
   test => 'TestLoginInfo' },
 { name => "the signed-in page never links to the interface", file => "internal/web/server.go", unit => "./internal/web",
   from => 'UI: bundleLive(uiFiles)}', to => 'UI: false}',
   test => 'TestPagesFollowTheSession' },
 { name => "the UI source hash takes in line endings", file => "test/repo/uibundle_test.go", unit => "./test/repo",
   from => 'sum := sha256.Sum256(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")))', to => 'sum := sha256.Sum256(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\r\n")))',
   test => 'TestUISourceHashCanFail' },
 { name => "the UI source hash counts the tests and the tour", file => "test/repo/uibundle_test.go", unit => "./test/repo",
   from => 'if !strings.Contains(rel, "/") && uiSkipDirs[rel] {', to => 'if !strings.Contains(rel, "/") && rel == "node_modules" {',
   test => 'TestUISourceHashCanFail' },
 { name => "a hand-edited bundle file passes", file => "test/repo/uibundle_test.go", unit => "./test/repo",
   from => "\t\tcase rec != hex.EncodeToString(sum[:]):", to => "\t\tcase false && rec != hex.EncodeToString(sum[:]):",
   test => 'TestUIBundleCheckCanFail' },
]
