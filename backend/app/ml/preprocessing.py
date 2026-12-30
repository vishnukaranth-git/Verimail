import re
from html.parser import HTMLParser

from sklearn.feature_extraction.text import ENGLISH_STOP_WORDS

_TOKEN_PATTERN = re.compile(
    r"(?:₹|\$|€|£)?\d[\d,]*(?:\.\d+)?(?:million|crore|lakh|[kmb])?%?"
    r"|[a-z][a-z0-9]*(?:['’-][a-z0-9]+)*",
    re.IGNORECASE,
)
_PRESERVED_STOP_WORDS = {"no", "not", "never", "without", "fee", "fees", "pay", "paid", "payment", "interview", "salary", "job"}
STOP_WORDS = frozenset(ENGLISH_STOP_WORDS - _PRESERVED_STOP_WORDS)


class _VisibleTextParser(HTMLParser):
    """Extract user-visible text while dropping script and style contents."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._hidden_depth = 0
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in {"script", "style", "head", "title"}:
            self._hidden_depth += 1
        elif tag.lower() in {"p", "div", "br", "li", "tr", "h1", "h2", "h3"} and not self._hidden_depth:
            self.parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style", "head", "title"} and self._hidden_depth:
            self._hidden_depth -= 1
        elif tag.lower() in {"p", "div", "br", "li", "tr", "h1", "h2", "h3"} and not self._hidden_depth:
            self.parts.append(" ")

    def handle_data(self, data: str) -> None:
        if not self._hidden_depth:
            self.parts.append(data)


def clean_text(value: str | None) -> str:
    """Remove markup and normalize whitespace without dropping meaningful amounts or negation."""
    if not value:
        return ""
    parser = _VisibleTextParser()
    try:
        parser.feed(value)
        parser.close()
        visible = " ".join(parser.parts)
    except Exception:
        # Malformed email HTML should still be processed as text.
        visible = re.sub(r"<[^>]{0,1000}>", " ", value)
    return re.sub(r"\s+", " ", visible).strip().lower()


def tokenize(value: str) -> list[str]:
    return _TOKEN_PATTERN.findall(clean_text(value))
