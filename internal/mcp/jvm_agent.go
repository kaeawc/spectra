package mcp

import (
	"context"

	"github.com/kaeawc/spectra/internal/jvm"
)

// jvmAgentOps is how the jvm tool's agent-backed operations (attach, mbeans,
// mbean_read, mbean_invoke, probe) reach the spectra agent inside a JVM. The
// default runs the jvm package's functions over ctx's killable runner; the
// contract recorder replaces it with replayed jcmd and agent answers (the
// counterpart of cmd/spectra's jvmAgentClient).
type jvmAgentOps struct {
	Attach               func(ctx context.Context, pid int, jar string) (jvm.AgentStatus, error)
	MBeans               func(ctx context.Context, pid int) (jvm.MBeansResult, error)
	ReadMBeanAttribute   func(ctx context.Context, pid int, mbean, attribute string) (jvm.MBeanAttributeValue, error)
	InvokeMBeanOperation func(ctx context.Context, pid int, mbean, operation string) (jvm.MBeanInvocation, error)
	Probes               func(ctx context.Context, pid int) (jvm.AgentProbes, error)
}

var jvmAgent = jvmAgentOps{
	Attach: func(ctx context.Context, pid int, jar string) (jvm.AgentStatus, error) {
		return jvm.AttachAgent(pid, jar, jvm.ContextRunner(ctx))
	},
	MBeans: func(ctx context.Context, pid int) (jvm.MBeansResult, error) {
		return jvm.FetchMBeans(pid, jvm.ContextRunner(ctx))
	},
	ReadMBeanAttribute: func(ctx context.Context, pid int, mbean, attribute string) (jvm.MBeanAttributeValue, error) {
		return jvm.ReadMBeanAttribute(pid, mbean, attribute, jvm.ContextRunner(ctx))
	},
	InvokeMBeanOperation: func(ctx context.Context, pid int, mbean, operation string) (jvm.MBeanInvocation, error) {
		return jvm.InvokeMBeanOperation(pid, mbean, operation, jvm.ContextRunner(ctx))
	},
	Probes: func(ctx context.Context, pid int) (jvm.AgentProbes, error) {
		return jvm.FetchAgentProbes(pid, jvm.ContextRunner(ctx))
	},
}
