// Package argoplugin implements the Argo Workflows HTTP Executor Plugin wire
// protocol for executing Paymos Merchant API v1 actions and webhook verification
// as a hardened loopback sidecar container.
package argoplugin

const (
	// argoRPCBasePath is combined with "/v1/template.execute" to form the exact
	// Argo Workflows Executor Plugin sidecar RPC route.
	argoRPCBasePath = "/api"

	// ExecuteTemplatePath is the canonical Argo Workflows Executor Plugin HTTP RPC path.
	ExecuteTemplatePath = argoRPCBasePath + "/v1/template.execute"

	// HealthzPath is the read-only sidecar liveness/readiness probe path.
	HealthzPath = "/healthz"

	// DefaultListenAddr is the default loopback bind address for the Argo sidecar.
	DefaultListenAddr = "127.0.0.1:4355"

	// DefaultTokenFile is the standard Kubernetes token file mounted by Argo Workflows.
	DefaultTokenFile = "/var/run/argo/token"

	// DefaultWaitRequeueSeconds is the default non-blocking Argo controller poll interval.
	DefaultWaitRequeueSeconds = 10

	// MinWaitRequeueSeconds is the minimum permitted wait_invoice requeue interval.
	MinWaitRequeueSeconds = 5

	// MaxWaitRequeueSeconds is the maximum permitted wait_invoice requeue interval.
	MaxWaitRequeueSeconds = 300

	// MaxArgoTokenBytes bounds the sidecar authentication token size.
	MaxArgoTokenBytes = 4096
)

// NodePhase represents the Argo Workflows NodeResult phase.
type NodePhase string

const (
	PhaseRunning   NodePhase = "Running"
	PhaseSucceeded NodePhase = "Succeeded"
	PhaseFailed    NodePhase = "Failed"
	PhaseError     NodePhase = "Error"
)

// Parameter represents a single Argo Workflows output parameter name/value pair.
type Parameter struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Outputs represents Argo Workflows NodeResult outputs.
type Outputs struct {
	Parameters []Parameter `json:"parameters,omitempty"`
}

// NodeResult represents the node status returned to the Argo Workflows controller.
type NodeResult struct {
	Phase   NodePhase `json:"phase"`
	Message string    `json:"message,omitempty"`
	Outputs *Outputs  `json:"outputs,omitempty"`
}

// ExecuteTemplateReply is the exact Argo Workflows Executor Plugin HTTP response envelope.
// When a plugin does not handle a template (missing plugin.paymos), an empty JSON object "{}"
// is returned with HTTP 200.
type ExecuteTemplateReply struct {
	Node    *NodeResult `json:"node,omitempty"`
	Requeue string      `json:"requeue,omitempty"`
}
