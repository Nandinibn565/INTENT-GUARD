from pathlib import Path


MAX_READ_BYTES = 1_000_000


def read_file(file_path, workspace_root=None):
    """Read a UTF-8 file only from inside the configured workspace."""
    root = Path(workspace_root or Path.cwd()).resolve()
    target = (root / file_path).resolve()

    try:
        target.relative_to(root)
    except ValueError:
        raise PermissionError("File path is outside the workspace.")

    if not target.is_file():
        raise FileNotFoundError("The requested workspace file was not found.")

    if target.stat().st_size > MAX_READ_BYTES:
        raise ValueError("File exceeds the maximum allowed read size.")

    return target.read_text(encoding="utf-8")


def register_read_file_tool(registry, workspace_root=None):
    """Register the workspace-confined read-only file tool."""
    root = Path(workspace_root or Path.cwd()).resolve()

    return registry.register(
        "read_file",
        lambda file_path: read_file(file_path, workspace_root=root),
        description="Read a UTF-8 file within the project workspace",
    )
