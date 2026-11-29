"""Tests for selection parser module."""

import pytest
from airstrike.core.selection_parser import (
    SelectionParser,
    SelectionResult,
    SelectionItem,
    ParseError,
    parse_selection,
)


class TestSelectionParser:
    """Test SelectionParser class."""

    @pytest.fixture
    def parser(self):
        """Create a parser instance."""
        return SelectionParser()

    def test_parse_single_item(self, parser):
        """Test parsing single item."""
        result = parser.parse("1")
        
        assert result.valid is True
        assert len(result.items) == 1
        assert result.items[0].index == 1
        assert result.items[0].count == 1

    def test_parse_single_item_with_count(self, parser):
        """Test parsing single item with count."""
        result = parser.parse("1[100]")
        
        assert result.valid is True
        assert len(result.items) == 1
        assert result.items[0].index == 1
        assert result.items[0].count == 100

    def test_parse_multiple_items(self, parser):
        """Test parsing multiple items."""
        result = parser.parse("1,2,3")
        
        assert result.valid is True
        assert len(result.items) == 3
        assert result.items[0].index == 1
        assert result.items[1].index == 2
        assert result.items[2].index == 3

    def test_parse_multiple_items_with_counts(self, parser):
        """Test parsing multiple items with counts."""
        result = parser.parse("1[100],2[1000],3")
        
        assert result.valid is True
        assert len(result.items) == 3
        assert result.items[0].index == 1
        assert result.items[0].count == 100
        assert result.items[1].index == 2
        assert result.items[1].count == 1000
        assert result.items[2].index == 3
        assert result.items[2].count == 1

    def test_parse_with_spaces(self, parser):
        """Test parsing with spaces."""
        result = parser.parse(" 1 , 2 , 3 ")
        
        assert result.valid is True
        assert len(result.items) == 3

    def test_parse_empty_string(self, parser):
        """Test parsing empty string."""
        result = parser.parse("")
        
        assert result.valid is False
        assert "Empty selection" in result.error

    def test_parse_invalid_format(self, parser):
        """Test parsing invalid format."""
        result = parser.parse("abc")
        
        assert result.valid is False
        assert "Invalid format" in result.error

    def test_parse_negative_index(self, parser):
        """Test parsing negative index."""
        result = parser.parse("-1")
        
        assert result.valid is False
        assert ("Index must be >= 1" in result.error or "Invalid format" in result.error)

    def test_parse_zero_index(self, parser):
        """Test parsing zero index."""
        result = parser.parse("0")
        
        assert result.valid is False
        assert "Index must be >= 1" in result.error

    def test_parse_negative_count(self, parser):
        """Test parsing negative count."""
        result = parser.parse("1[-100]")
        
        assert result.valid is False
        assert ("Count must be >= 1" in result.error or "Invalid format" in result.error)

    def test_parse_duplicate_indices(self, parser):
        """Test parsing duplicate indices."""
        result = parser.parse("1,2,1")
        
        assert result.valid is False
        assert "Duplicate index" in result.error

    def test_parse_index_exceeds_max(self, parser):
        """Test parsing index exceeding maximum."""
        parser = SelectionParser(max_index=10)
        result = parser.parse("11")
        
        assert result.valid is False
        assert "exceeds maximum" in result.error

    def test_parse_count_exceeds_max(self, parser):
        """Test parsing count exceeding maximum."""
        parser = SelectionParser(max_count=100)
        result = parser.parse("1[200]")
        
        assert result.valid is False
        assert "exceeds maximum" in result.error

    def test_parse_too_many_items(self, parser):
        """Test parsing too many items."""
        parser = SelectionParser(max_items=2)
        result = parser.parse("1,2,3")
        
        assert result.valid is False
        assert "Too many selections" in result.error

    def test_get_indices(self, parser):
        """Test getting indices from result."""
        result = parser.parse("1,3,5")
        indices = result.get_indices()
        assert indices == [1, 3, 5]

    def test_get_counts(self, parser):
        """Test getting counts from result."""
        result = parser.parse("1[10],2[20],3")
        counts = result.get_counts()
        assert counts == [10, 20, 1]

    def test_format_confirmation(self, parser):
        """Test formatting confirmation."""
        result = parser.parse("1[100],2")
        confirmation = parser.format_confirmation(result, lambda idx: f"Item{idx}")
        
        assert "Selection Summary" in confirmation
        assert "Item1" in confirmation
        assert "count: 100" in confirmation
        assert "Item2" in confirmation

    def test_parse_network_selection(self, parser):
        """Test network selection parsing (single only)."""
        result = parser.parse_network_selection("1", max_networks=5)
        
        assert result.valid is True
        assert len(result.items) == 1
        
        # Multiple networks should fail
        result = parser.parse_network_selection("1,2", max_networks=5)
        assert result.valid is False

    def test_parse_client_selection(self, parser):
        """Test client selection parsing (multi allowed)."""
        result = parser.parse_client_selection("1,2,3", max_clients=5)
        
        assert result.valid is True
        assert len(result.items) == 3


class TestSelectionItem:
    """Test SelectionItem dataclass."""

    def test_creation(self):
        """Test SelectionItem creation."""
        item = SelectionItem(index=1, count=100)
        assert item.index == 1
        assert item.count == 100

    def test_default_count(self):
        """Test default count."""
        item = SelectionItem(index=1)
        assert item.count == 1

    def test_invalid_count(self):
        """Test invalid count raises error."""
        with pytest.raises(ValueError):
            SelectionItem(index=1, count=0)

    def test_invalid_index(self):
        """Test invalid index raises error."""
        with pytest.raises(ValueError):
            SelectionItem(index=0, count=1)


class TestParseSelectionFunction:
    """Test parse_selection convenience function."""

    def test_basic_parsing(self):
        """Test basic parsing."""
        result = parse_selection("1,2,3")
        
        assert result.valid is True
        assert len(result.items) == 3


if __name__ == "__main__":
    pytest.main([__file__, "-v"])