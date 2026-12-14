module kevaso.com/provider-cloudflare

go 1.27

toolchain go1.27.4

require (
	go.yaml.in/yaml/v3 v3.0.6
	kevaso.com/core v0.1.0-rc.19
	kevaso.com/core/api v0.0.0-20261213065836-2e89892141d3
	kevaso.com/core/sdk v0.0.0-20261213065836-2e89892141d3
)

require (
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260817212433-ac3dfec99bb1 // indirect
	google.golang.org/grpc v1.85.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

tool kevaso.com/core/hack/mutate
