# README pictures

`desktop.png` and `desktop-dark.png` are the web interface at 1920 by 1080, made by the browser tour's box with a small made-up configuration (documentation addresses only). Regenerate them with Node and Edge installed (see `ui/README.md`):

    FLINTWALL_UI_SHOT=assets/readme go test ./internal/web -run TestUIScreenshot -count=1 -v

The test is `internal/web/readmeshot_test.go` and the browser side is `ui/e2e/readme-shot.mjs`. Look at the pictures before committing them.
