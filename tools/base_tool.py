"""
base_tool.py - Base class for real security tools
"""
import asyncio
import time
from abc import ABC, abstractmethod
from typing import Dict, Any, List, Optional
from dataclasses import dataclass
from enum import Enum


class Severity(Enum):
    """Vulnerability severity levels."""
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


@dataclass
class Finding:
    """A security finding from a tool."""
    name: str
    severity: Severity
    description: str  # 2-4 lines explaining the issue
    location: str
    evidence: str = ""
    recommendation: str = ""
    cvss_score: float = 0.0
    cve_ids: List[str] = None
    
    def __post_init__(self):
        if self.cve_ids is None:
            self.cve_ids = []


@dataclass
class ToolResult:
    """Result from a security tool scan."""
    tool_name: str
    status: str  # success, error, timeout
    findings: List[Finding]
    start_time: float
    end_time: float
    error_message: str = ""
    
    @property
    def duration(self) -> float:
        return self.end_time - self.start_time
    
    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)
    
    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)
    
    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.MEDIUM)
    
    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.LOW)


class SecurityTool(ABC):
    """Base class for all security scanning tools."""
    
    def __init__(self, name: str, category: str, description: str):
        self.name = name
        self.category = category
        self.description = description
        self.timeout = 60  # Default timeout in seconds
    
    async def scan(self, target: str, options: Optional[Dict[str, Any]] = None) -> ToolResult:
        """Execute the security scan with timeout."""
        start_time = time.time()
        
        try:
            # Run scan with timeout
            findings = await asyncio.wait_for(
                self._execute_scan(target, options or {}),
                timeout=self.timeout
            )
            
            return ToolResult(
                tool_name=self.name,
                status="success",
                findings=findings,
                start_time=start_time,
                end_time=time.time()
            )
            
        except asyncio.TimeoutError:
            return ToolResult(
                tool_name=self.name,
                status="timeout",
                findings=[],
                start_time=start_time,
                end_time=time.time(),
                error_message=f"Scan timed out after {self.timeout} seconds"
            )
            
        except Exception as e:
            return ToolResult(
                tool_name=self.name,
                status="error",
                findings=[],
                start_time=start_time,
                end_time=time.time(),
                error_message=str(e)
            )
    
    @abstractmethod
    async def _execute_scan(self, target: str, options: Dict[str, Any]) -> List[Finding]:
        """
        Execute the actual scan logic.
        Must be implemented by each tool.
        Returns list of findings.
        """
        pass
    
    def _normalize_url(self, url: str) -> str:
        """Normalize URL format."""
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        return url.rstrip('/')
    
    def _extract_domain(self, url: str) -> str:
        """Extract domain from URL."""
        from urllib.parse import urlparse
        parsed = urlparse(self._normalize_url(url))
        return parsed.netloc
