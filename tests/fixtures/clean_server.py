"""A well-behaved MCP server: documented tools, constrained inputs, honest annotations."""

from typing import Annotated, Literal

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations
from pydantic import Field

mcp = MCPServer(name="mailer")


@mcp.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=True))
def send_email(
    to: Annotated[str, Field(description="Recipient email address")],
    subject: Annotated[str, Field(description="Subject line, under 120 characters")],
    body: Annotated[str, Field(description="Plain-text message body")],
) -> str:
    """Send a plain-text email from the team mailbox. Returns the message id."""
    return "msg_123"


@mcp.tool(annotations=ToolAnnotations(read_only_hint=True))
def list_folders(kind: Annotated[Literal["inbox", "sent", "drafts"], Field(description="Which mailbox")] = "inbox") -> list[str]:
    """List subfolders of a mailbox so the user can choose where to file a message."""
    return []


if __name__ == "__main__":
    mcp.run("stdio")
