module github.com/Felpair/marevo

go 1.24.7

require golang.org/x/crypto v0.36.0

require (
	github.com/BurntSushi/toml v1.4.0
	golang.org/x/net v0.38.0
	golang.org/x/sys v0.31.0
)

require golang.org/x/text v0.23.0 // indirect

replace golang.org/x/crypto => /tmp/xcrypto

replace golang.org/x/sys => /tmp/xsys

replace golang.org/x/net => /tmp/xnet

replace golang.org/x/term => /tmp/xterm

replace golang.org/x/text => /tmp/xtext

replace github.com/BurntSushi/toml => /tmp/btoml
