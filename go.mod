module flintwall.org/flintwall

go 1.27

toolchain go1.27.4

require (
	github.com/florianl/go-nflog/v2 v2.3.0
	github.com/google/go-tpm v0.9.8
	github.com/katalix/go-l2tp v0.1.8
	github.com/klauspost/compress v1.20.5
	github.com/mdlayher/genetlink v1.4.0
	github.com/mdlayher/netlink v1.11.2
	github.com/miekg/dns v1.1.74
	github.com/oschwald/maxminddb-golang/v2 v2.9.1
	github.com/pkg/sftp v1.13.13
	github.com/ti-mo/conntrack v0.6.0
	github.com/ti-mo/netfilter v0.5.3
	github.com/vishvananda/netlink v1.3.1
	github.com/vishvananda/netns v0.0.5
	golang.org/x/crypto v0.60.0
	golang.org/x/net v0.63.0
	golang.org/x/sys v0.51.0
	golang.zx2c4.com/wireguard/wgctrl v0.0.0-20241231184526-a9ab2273dd10
)

require (
	github.com/go-kit/kit v0.13.0 // indirect
	github.com/go-kit/log v0.2.1 // indirect
	github.com/go-logfmt/logfmt v0.5.1 // indirect
	github.com/google/go-cmp v0.7.0 // indirect
	github.com/kr/fs v0.1.0 // indirect
	github.com/mdlayher/socket v0.6.1 // indirect
	github.com/pkg/errors v0.9.1 // indirect
	golang.org/x/sync v0.24.0 // indirect
	golang.zx2c4.com/wireguard v0.0.0-20231211153847-12269c276173 // indirect
)

replace github.com/katalix/go-l2tp => ./third_party/go-l2tp
