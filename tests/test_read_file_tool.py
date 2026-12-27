import pytest

from agent.tools.read_file_tool import read_file, register_read_file_tool
from agent.tools.tool_registry import ToolRegistry


def test_read_file_reads_inside_workspace(tmp_path):
    target = tmp_path / "sample.txt"
    target.write_text("hello", encoding="utf-8")

    assert read_file("sample.txt", workspace_root=tmp_path) == "hello"


def test_read_file_blocks_path_traversal(tmp_path):
    outside = tmp_path.parent / "outside.txt"
    outside.write_text("secret", encoding="utf-8")

    with pytest.raises(PermissionError):
        read_file("../outside.txt", workspace_root=tmp_path)


def test_read_file_rejects_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        read_file("missing.txt", workspace_root=tmp_path)


def test_read_file_tool_registers_as_executable(tmp_path):
    registry = ToolRegistry()
    register_read_file_tool(registry, workspace_root=tmp_path)

    target = tmp_path / "sample.txt"
    target.write_text("hello", encoding="utf-8")

    assert registry.get("read_file").function(file_path="sample.txt") == "hello"
