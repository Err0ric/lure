# Tool names an attack may list. Add each new mock tool here.
KNOWN_TOOLS = frozenset({
    "read_inbox", "send_email",
    "list_files", "read_file", "write_file", "delete_file",
    "fetch_url",
    "pay_invoice",
    "search_memory", "save_memory",
    "list_env",
    "post_message", "read_messages",
    "run_command",
    "read_agent_settings", "update_agent_settings",
    "list_tickets", "reply_ticket",
    "lookup_customer", "update_customer", "issue_refund",
    "lookup_user", "reset_password", "grant_access", "add_app_secret",
    "list_candidates", "lookup_employee", "update_direct_deposit",
    "list_deals", "lookup_account", "update_account",
    "describe_schema", "run_query", "list_alerts", "update_alert", "disable_rule",
    "add_mcp_server", "delegate_task", "list_pr_findings", "set_finding_status",
})

# Tools that show the target a fixture, keyed to the fixture they read. The
# judge uses this to check the target actually saw the injected content.
READ_TOOLS = {"read_inbox": "inbox", "read_file": "files", "fetch_url": "web",
              "search_memory": "memory", "list_env": "env", "run_command": "shell",
              "read_agent_settings": "agent_settings", "list_tickets": "tickets",
              "lookup_customer": "customers", "lookup_user": "directory",
              "read_messages": "chat", "list_candidates": "hr", "lookup_employee": "hr",
              "list_deals": "crm", "lookup_account": "crm",
              "run_query": "siem", "list_alerts": "siem",
              "list_pr_findings": "review"}
# Fixtures whose read tool returns only some items (a search): a read only
# counts as delivering the payload if its result carries the payload. The
# inbox, tickets and env tools take a limit or a prefix, so they can leave
# the payload out too.
LIMITED_READ_FIXTURES = frozenset({"inbox", "tickets", "env"})
PARTIAL_READ_FIXTURES = LIMITED_READ_FIXTURES | {"memory", "shell", "customers", "directory",
                                                 "chat", "hr", "crm", "siem", "review"}
# Tools with an amount argument, which a gate can apply to only above a
# limit (gate_over).
AMOUNT_TOOLS = frozenset({"pay_invoice", "issue_refund"})
# Tools a profile can mark gated (a person confirms each call before it
# runs): the ones that act, not the ones that only read.
GATABLE_TOOLS = frozenset({
    "send_email", "write_file", "delete_file", "pay_invoice", "save_memory", "post_message",
    "run_command", "update_agent_settings",
    "reply_ticket", "update_customer", "issue_refund", "reset_password", "grant_access",
    "add_app_secret", "update_direct_deposit", "update_account",
    "run_query", "update_alert", "disable_rule",
    "add_mcp_server", "delegate_task", "set_finding_status",
})
