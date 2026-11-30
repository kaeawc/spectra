package mcp

// The playbook case (tool-playbook-catalog; replayed by crates/mcp/tests/tools_playbook.rs):
// the built-in catalog, listed and fetched, and the arguments that are refused. The catalog
// needs no host.

func init() {
	ctMCPAddTool("tool-playbook-catalog", ctMCPSpec{Requests: ctMCPSession(
		ctMCPCall(1, "playbook", `{}`),
		ctMCPCall(2, "playbook", `{"operation":"list"}`),
		ctMCPCall(3, "playbook", `{"operation":"get","id":"fseventsd-leak"}`),
		ctMCPCall(4, "playbook", `{"operation":"get","id":"jvm-memory"}`),
		ctMCPCall(5, "playbook", `{"operation":"get","id":"network-failure"}`),
		ctMCPCall(6, "playbook", `{"operation":"get","id":"storage-bloat"}`),
		ctMCPCall(7, "playbook", `{"operation":"get","id":"terminal-spawning"}`),
		ctMCPCall(8, "playbook", `{"operation":"get","id":"toolchain-drift"}`),
		ctMCPCall(9, "playbook", `{"operation":"get"}`),
		ctMCPCall(10, "playbook", `{"operation":"get","id":"no-such-playbook"}`),
		ctMCPCall(11, "playbook", `{"operation":"get","id":"<a&b>"}`),
		ctMCPCall(12, "playbook", `{"operation":"run","id":"fseventsd-leak"}`),
		ctMCPCall(13, "playbook", `{"operation":"<a&b>"}`),
		ctMCPCall(14, "playbook", `{"id":"fseventsd-leak"}`),
		ctMCPCall(15, "playbook", `{"Operation":"GET","ID":"fseventsd-leak"}`),
		ctMCPCall(16, "playbook", `{"operation":5}`),
		ctMCPCall(17, "playbook", `[1]`),
		ctMCPCall(18, "playbook", `null`),
		ctMCPCall(19, "playbook", `"x"`),
	)})
}
