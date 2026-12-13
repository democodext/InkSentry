"""Provider-independent live web research adapter package."""

from app.adapters.research.base import (
    PublicSourceSnapshot,
    ResearchProvider,
    ResearchSearchHit,
    ResearchSearchResponse,
)
from app.adapters.research.brave_adapter import BraveSearchResearchAdapter
from app.adapters.research.null_adapter import LIVE_RESEARCH_NOT_CONFIGURED, NullResearchAdapter
from app.adapters.research.tavily_adapter import TavilyResearchAdapter

__all__ = [
    "BraveSearchResearchAdapter",
    "LIVE_RESEARCH_NOT_CONFIGURED",
    "NullResearchAdapter",
    "PublicSourceSnapshot",
    "ResearchProvider",
    "ResearchSearchHit",
    "ResearchSearchResponse",
    "TavilyResearchAdapter",
]
