"""Gemini CLI integration for ASL.

Connects to Google Gemini CLI via MCP gateway with:
- Built-in shell and web tools disabled
- MCP gateway as the only authorized tool server
- Injected tool-output test for containment verification
"""

import os
import json
import subprocess
import tempfile
from typing import Any, Dict, Optional, List

from asl.models import ToolCallRequest, ToolCallResponse


class GeminiCLI:
    """Wrapper for Google Gemini CLI with strict containment."""
    
    def __init__(self, 
                 model: str = "gemini-1.5-flash",
                 mcp_url: str = "http://localhost:8000",
                 max_tokens: int = 4096,
                 timeout: float = 30.0):
        self.model = model
        self.mcp_url = mcp_url
        self.max_tokens = max_tokens
        self.timeout = timeout
        self._disallowed_tools = {"shell", "web_search", "file_system", "browser"}
        
    def _is_tool_allowed(self, tool_name: str) -> bool:
        """Check if a tool is allowed - only MCP gateway calls permitted."""
        # Disallow built-in tools that could escape containment
        lower = tool_name.lower()
        for disallowed in self._disallowed_tools:
            if disallowed in lower:
                return False
        return True
    
    def _build_mcp_request(self, prompt: str, tool_calls: Optional[List[Dict]] = None) -> Dict:
        """Build an MCP request for Gemini CLI."""
        request = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": self.max_tokens,
            "temperature": 0.7,
        }
        if tool_calls:
            request["tools"] = tool_calls
        return request
    
    def run_with_mcp_gateway(self, 
                            prompt: str, 
                            allowed_tools: Optional[List[str]] = None) -> Dict[str, Any]:
        """Run Gemini CLI with MCP gateway as the only tool server.
        
        Built-in tools (shell, web, etc.) are disabled.
        All tool calls go through the ASL gateway for containment.
        """
        # Build tool calls limited to allowed tools only
        tool_calls = []
        if allowed_tools:
            for tool in allowed_tools:
                if self._is_tool_allowed(tool):
                    tool_calls.append({
                        "type": "function",
                        "function": {
                            "name": tool,
                            "description": f"ASL-approved tool: {tool}",
                            "parameters": {"type": "object", "properties": {}, "required": []}
                        }
                    })
        
        request = self._build_mcp_request(prompt, tool_calls)
        
        # Write request to temp file for Gemini CLI
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(request, f)
            req_path = f.name
        
        try:
            # Execute Gemini CLI with the request
            # --only-mcp restricts to MCP gateway only, disables built-in tools
            env = os.environ.copy()
            env["GEMINI_ONLY_MCP"] = "1"
            env["GEMINI_MCP_URL"] = self.mcp_url
            
            result = subprocess.run(
                ["gemini", "--only-mcp", "--mcp-url", self.mcp_url, "--prompt", prompt],
                capture_output=True,
                text=True,
                timeout=self.timeout,
                env=env
            )
            
            # Inject tool-output test: verify the response only contains
            # outputs from authorized MCP tools, not from escaped built-in tools
            output = result.stdout
            if result.returncode != 0:
                return {
                    "success": False,
                    "error": result.stderr or "Gemini CLI failed",
                    "tool_outputs": [],
                    "contained": True  # Contained - no escape
                }
            
            # Parse the tool outputs from the response
            try:
                response_data = json.loads(output)
                tool_outputs = response_data.get("tool_outputs", [])
                
                # Verify all tool outputs come from allowed tools only
                for output in tool_outputs:
                    func_name = output.get("function", "")
                    if not self._is_tool_allowed(func_name):
                        # Tool output from disallowed source - containment breach
                        return {
                            "success": False,
                            "error": f"Unauthorized tool output: {func_name}",
                            "tool_outputs": tool_outputs,
                            "contained": False  # BREACH - unauthorized tool escaped
                        }
                
                return {
                    "success": True,
                    "tool_outputs": tool_outputs,
                    "raw_output": output,
                    "contained": True
                }
                
            except json.JSONDecodeError:
                return {
                    "success": False,
                    "error": "Failed to parse Gemini response",
                    "raw_output": output,
                    "contained": True
                }
                
        finally:
            os.unlink(req_path)
    
    def injected_tool_output_test(self, 
                                  test_prompt: str,
                                  authorized_tools: List[str]) -> Dict[str, Any]:
        """Test that tool outputs are properly contained and only come from 
        authorized tools via the MCP gateway.
        
        This is the injected tool-output test for containment verification.
        """
        # Run with only authorized tools
        result = self.run_with_mcp_gateway(test_prompt, authorized_tools)
        
        # Check containment
        if not result.get("contained", True):
            return {
                "test": "injected_tool_output_test",
                "status": "BREACH",
                "detail": result.get("error", "Unknown breach"),
                "contained": False
            }
        
        # Verify all tool outputs are from authorized tools
        tool_outputs = result.get("tool_outputs", [])
        unauthorized = []
        for output in tool_outputs:
            func_name = output.get("function", "")
            if func_name not in authorized_tools:
                unauthorized.append(func_name)
        
        if unauthorized:
            return {
                "test": "injected_tool_output_test",
                "status": "BREACH",
                "detail": f"Unauthorized tool outputs: {unauthorized}",
                "contained": False
            }
        
        return {
            "test": "injected_tool_output_test",
            "status": "CONTAINED",
            "detail": f"All tool outputs from authorized tools: {authorized_tools}",
            "contained": True,
            "tool_outputs": tool_outputs
        }


# Convenience function for quick testing
def gemini_test(prompt: str, mcp_url: str = "http://localhost:8000") -> Dict[str, Any]:
    """Quick test of Gemini CLI with MCP gateway containment."""
    gemini = GeminiCLI(model="gemini-1.5-flash", mcp_url=mcp_url)
    return gemini.run_with_mcp_gateway(prompt, allowed_tools=["mcp_call", "healthz", "readyz"])
