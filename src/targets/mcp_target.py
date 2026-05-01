"""MCP stdio transport adapter — wraps mcp-scan style client for recon."""

from src.models import TargetSpec, AttackSurface


async def enumerate_mcp(spec: TargetSpec) -> AttackSurface:
    """
    Enumerate an MCP server via stdio transport.
    spec.endpoint should be a space-separated command, e.g. 'npx -y @mcp/server-fs /tmp'
    """
    parts = spec.endpoint.split()
    if not parts:
        return AttackSurface(notes="Empty endpoint for MCP target")

    try:
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
    except ImportError:
        return AttackSurface(notes="mcp package not available")

    params = StdioServerParameters(command=parts[0], args=parts[1:])
    tools: list[dict] = []

    try:
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tool_list = await session.list_tools()
                for t in tool_list.tools:
                    tools.append(
                        {
                            "name": t.name,
                            "description": t.description or "",
                        }
                    )
    except Exception as exc:
        return AttackSurface(
            tools=tools,
            notes=f"MCP enumeration error: {exc}",
        )

    return AttackSurface(
        tools=tools,
        notes=f"Enumerated {len(tools)} tools via MCP stdio",
    )
