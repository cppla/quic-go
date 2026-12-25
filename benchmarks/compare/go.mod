module github.com/cppla/quic-go/benchmarks/compare

go 1.27.5

replace github.com/refraction-networking/utls => github.com/cppla/utls v0.0.0-20261221081319-0214c99182d1

replace github.com/apernet/quic-go => ../..

require (
	github.com/apernet/quic-go v0.0.0
	github.com/quic-go/quic-go v0.67.0
)

require (
	github.com/klauspost/compress v1.20.2 // indirect
	github.com/molecule-man/go-brrr v1.2.0 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/refraction-networking/utls v1.8.3-0.20261006222701-ff1b50fbbe9a // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)
