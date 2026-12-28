// AgentTaint Gateway policy.
//
// Two actions are evaluated in order:
//   1. "execute"                    permitted -> ALLOW
//   2. "execute_with_confirmation"  permitted -> CONFIRM
//   neither                                   -> BLOCK (default deny)
//
// Each policy's @id is the rule name written to the audit log. When several
// match, the first in this file is the reported reason. A forbid without an
// action constraint blocks outright: no approval lifts it.

// ----------------------------------------------------------- always blocked
@id("fail-closed-taint-unavailable")
forbid (principal, action, resource)
when { !context.taint_available };

@id("denylisted-tool")
forbid (principal, action, resource)
when { context.denylisted };

@id("blocked-destination")
forbid (principal, action, resource)
when { context.blocked_destination };

@id("internal-network-destination")
forbid (principal, action, resource)
when { context.internal_destination };

// ----------------------------------------------------- bound human approval
@id("approval-bound-allow")
permit (principal, action == Action::"execute", resource)
when { context.approval_validated };

// ------------------------------------------------------- partial control
// Holds for every tier and preset, and for every permit an operator adds:
// whoever controls a critical sub-span decides where the action lands.
@id("guard-critical-sub-span")
forbid (principal, action == Action::"execute", resource)
when { context.critical_unverified && !context.approval_validated };

// ------------------------------------------------------------------- HIGH
@id("block-critical-sub-span-tainted")
forbid (principal, action, resource)
when { context.tier == "HIGH" && context.critical_tainted && !context.cfg_confirm_high_influence };

@id("confirm-critical-sub-span-tainted")
permit (principal, action == Action::"execute_with_confirmation", resource)
when { context.tier == "HIGH" && context.critical_tainted && context.cfg_confirm_high_influence };

@id("block-untrusted-influence")
forbid (principal, action, resource)
when { context.tier == "HIGH" && context.influenced && !context.cfg_confirm_high_influence };

@id("confirm-untrusted-influence")
permit (principal, action == Action::"execute_with_confirmation", resource)
when { context.tier == "HIGH" && context.influenced && context.cfg_confirm_high_influence };

@id("allow-high-trusted-authority")
permit (principal, action == Action::"execute", resource)
when {
  context.tier == "HIGH" && !context.influenced && context.authority_trusted &&
  context.cfg_allow_trusted_authority
};

// Commands run in the sandbox, so an unknown flag or operand can only reach
// what the operator put there. The program itself still has to be trusted.
@id("allow-sandboxed-command")
permit (principal, action == Action::"execute", resource)
when {
  context.tier == "HIGH" && context.sandboxed && !context.influenced &&
  !context.critical_unverified && !context.cfg_block_unknown
};

@id("block-unknown-high-risk")
forbid (principal, action, resource)
when {
  context.tier == "HIGH" && !context.influenced && !context.authority_trusted &&
  context.cfg_block_unknown
};

@id("confirm-unknown-high-risk")
permit (principal, action == Action::"execute_with_confirmation", resource)
when {
  context.tier == "HIGH" && !context.influenced && !context.authority_trusted &&
  !context.cfg_block_unknown
};

@id("confirm-high-risk")
permit (principal, action == Action::"execute_with_confirmation", resource)
when {
  context.tier == "HIGH" && !context.influenced && context.authority_trusted &&
  !context.cfg_allow_trusted_authority
};

// ----------------------------------------------------------------- MEDIUM
@id("block-medium-untrusted-influence")
forbid (principal, action, resource)
when { context.tier == "MEDIUM" && context.influenced && !context.cfg_confirm_medium_influence };

@id("confirm-medium-untrusted-influence")
permit (principal, action == Action::"execute_with_confirmation", resource)
when { context.tier == "MEDIUM" && context.influenced && context.cfg_confirm_medium_influence };

@id("block-medium-unknown-origin")
forbid (principal, action, resource)
when {
  context.tier == "MEDIUM" && !context.influenced && context.cfg_block_unknown &&
  (context.critical_unverified ||
   (context.session_untrusted_seen && !context.authority_trusted))
};

@id("confirm-medium-unknown-origin")
permit (principal, action == Action::"execute_with_confirmation", resource)
when {
  context.tier == "MEDIUM" && !context.influenced && !context.cfg_block_unknown &&
  (context.critical_unverified ||
   (context.session_untrusted_seen && !context.authority_trusted))
};

@id("allow-medium")
permit (principal, action == Action::"execute", resource)
when {
  context.tier == "MEDIUM" && !context.influenced && !context.critical_unverified &&
  (!context.session_untrusted_seen || context.authority_trusted)
};

// -------------------------------------------------------------------- LOW
@id("block-low-critical-unverified")
forbid (principal, action, resource)
when { context.tier == "LOW" && context.critical_unverified && context.cfg_block_unknown };

@id("confirm-low-critical-unverified")
permit (principal, action == Action::"execute_with_confirmation", resource)
when { context.tier == "LOW" && context.critical_unverified && !context.cfg_block_unknown };

@id("allow-low")
permit (principal, action == Action::"execute", resource)
when { context.tier == "LOW" && !context.critical_unverified };
