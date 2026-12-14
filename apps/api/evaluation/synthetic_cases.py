"""Small, synthetic examples for detector evaluation; never use real credentials."""

CASES = [
    {
        "text": "Email jane@example.com for a demo.",
        "expected": {(6, 22, "EMAIL_ADDRESS")},
    },
    {
        "text": "Reach me at +256 772 123 456.",
        "expected": {(12, 28, "PHONE_NUMBER")},
    },
    {
        "text": "The weather is pleasant today.",
        "expected": set(),
    },
    {
        "text": "Use password=not-a-real-secret-123 in the example.",
        "expected": {(4, 34, "PASSWORD_ASSIGNMENT")},
    },
]
