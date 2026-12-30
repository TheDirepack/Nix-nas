package appmodel

import "fmt"

const (
	MinimumActivationSeconds = 180
	// ContainerStartSeconds is the start limit of a container unit. Podman
	// downloads a missing image within that start.
	ContainerStartSeconds = 900
	// ApplyLimitSeconds bounds a whole apply. Every step has its own limit; this
	// one only has to notice an apply that hangs.
	ApplyLimitSeconds = 7200
)

// PythonBuildSeconds bounds one image build, which may download the base image
// and the dependencies.
const PythonBuildSeconds = 900

// ContainerStartLimit leaves time to download an image.
var ContainerStartLimit = fmt.Sprintf("TimeoutStartSec=%d", ContainerStartSeconds)

// RestartDelay keeps a daemon that fails at once below the start limit, so that
// it recovers when a dependency such as the network returns.
const RestartDelay = "RestartSec=10"
