module ufg

go 1.27.0

require (
	github.com/cilium/ebpf v0.22.0
	github.com/ianlancetaylor/demangle v0.0.0-20261130012334-e0087895d102
	golang.org/x/sys v0.50.0
)

require gopkg.in/yaml.v3 v3.0.1 // indirect

tool github.com/cilium/ebpf/cmd/bpf2go
