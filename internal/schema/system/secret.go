package system

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// SecretPath is /system/secret.
const SecretPath = schema.NamedSecretPath

// generatedSecret is 32 random bytes as base64url, for value=auto.
func generatedSecret() ([]byte, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return []byte(base64.RawURLEncoding.EncodeToString(b)), nil
}

var secretName = schema.Matching(64, `^[a-z][a-z0-9_.-]*$`, "must be 1 to 64 lowercase letters, digits, _, . and -, starting with a letter")

var usablePrefix = func() schema.StringType {
	t := schema.Canonical(256, func(s string) (string, error) {
		s = strings.TrimSpace(s)
		if !strings.HasPrefix(s, "/") || strings.ContainsAny(s, " :,\"") {
			return "", errors.New("must be a path prefix such as /container")
		}
		if s != "/" {
			s = strings.TrimSuffix(s, "/")
		}
		return s, nil
	})
	t.Sample = "/container"
	return t
}()

// Secret is /system/secret: named secrets that fields refer to by name (A-1489).
var Secret = schema.Object{
	Path: SecretPath, Title: "Secrets", Kind: schema.Collection, Key: "name",
	Help: "Named secrets that settings refer to, such as a container's environment value or a registry password. A secret field takes secret-name:<name> instead of a value. The value is write-only: reads say only that it is set, and a configuration, its history and an export without secrets hold the name, never the value. A secret may be used only by fields under one of its usable-by prefixes.",
	Fields: []schema.Field{
		{Name: "name", Type: secretName, Required: true, Impact: live, Group: general,
			Help: "What fields refer to. It can't be changed while any field refers to it."},
		{Name: "value", Type: schema.SecretType{Generate: generatedSecret, Reveal: true, Check: func(p []byte) error {
			if len(p) == 0 || strings.ContainsAny(string(p), "\x00") {
				return errors.New("must not be empty or hold a NUL")
			}
			return nil
		}}, Required: true, Verbatim: true, Impact: live, Group: general,
			Help: "Write-only, stored encrypted. auto makes 32 random bytes as base64url and shows them once, on the reply to the write."},
		{Name: "usable-by", Type: schema.Set(usablePrefix, 32), Required: true, Impact: live, Group: "Access",
			Help: "The path prefixes whose fields may use this secret, such as /container. A field outside them is refused. There is no default: a secret that any field could use could be sent anywhere."},
		{Name: "comment", Type: schema.String(256), Impact: live, Group: general, Help: "What it is for."},
	},
	Status: []schema.StatusField{
		{Name: "is-set", Type: schema.Bool, Help: "Whether a value is stored."},
		{Name: "last-changed", Type: schema.Time, Help: "When the value was last written."},
		{Name: "referenced-by", Type: schema.String(2048), Help: "The fields in the running configuration that use it: path, row and field."},
		{Name: "readable", Type: schema.Bool, Help: "Whether the master key opens the value now. When not, fields using it cannot be applied."},
		{Name: "held-by-history", Type: schema.Gauge("count"), Help: "Retained revisions that name an older value of this secret, which keeps that value from being collected."},
	},
	Validate: func(c *schema.RowCheck) {
		if len(c.Get("usable-by").Items()) == 0 {
			c.Error("E-SECRET-3", "usable-by", "required", "must name at least one path prefix, so a secret is never usable by every field")
		}
	},
}
