import asyncio, os, sys
from mcp import Client, StdioServerParameters
from mcp.client.stdio import stdio_client

env = {**os.environ,
       "WBMCP_POLICY": "config/policy.yaml",
       "WBMCP_AUDIT": "logs/audit.jsonl",
       "WBMCP_BINARY": os.path.abspath("waybackurls.exe" if os.name == "nt" else "waybackurls"),
       "WBMCP_ROLE": "analyst"}

async def main():
    params = StdioServerParameters(command=sys.executable,
                                   args=["-m", "waybackurls_mcp.server"], env=env)
    async with Client(stdio_client(params)) as client:
        r = await client.call_tool("get_url_statistics", {"domain": sys.argv[1]})
        print(r.content[0].text)

asyncio.run(main())