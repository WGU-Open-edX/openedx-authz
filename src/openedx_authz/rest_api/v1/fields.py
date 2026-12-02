"""Fields serializer for the Open edX AuthZ REST API."""

from rest_framework import serializers


class CommaSeparatedListField(serializers.CharField):
    """Serializer for a comma-separated list of strings."""

    def to_internal_value(self, data):
        """Convert string separated by commas to list of unique items preserving order"""
        return list(dict.fromkeys(item.strip().lower() for item in data.split(",") if item.strip()))

    def to_representation(self, value):
        """Convert list to string separated by commas"""
        return ",".join(value).lower()


class CaseSensitiveCommaSeparatedListField(serializers.CharField):
    """Serializer for a comma-separated list of strings, case-sensitive."""

    def to_internal_value(self, data):
        """Convert string separated by commas to list of unique items preserving order"""
        return list(dict.fromkeys(item.strip() for item in data.split(",") if item.strip()))

    def to_representation(self, value):
        """Convert list to string separated by commas"""
        return ",".join(value)


class StrictCharField(serializers.CharField):
    """Serializer for a string that rejects other JSON types instead of converting them.

    DRF's ``CharField`` turns numbers into strings, so ``123`` would be accepted as ``"123"``.
    Fields whose value is returned or stored as sent need the client's own string.
    """

    def to_internal_value(self, data):
        """Reject a value that is not a string, then apply the usual ``CharField`` rules."""
        if not isinstance(data, str):
            self.fail("invalid")
        return super().to_internal_value(data)


class LowercaseCharField(serializers.CharField):
    """Serializer for a lowercase string."""

    def to_internal_value(self, data):
        """Convert string to lowercase"""
        return data.strip().lower()

    def to_representation(self, value):
        """Convert string to lowercase"""
        return value.strip().lower()
