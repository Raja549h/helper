import re

class TerminalSanitizer:
    """
    Sanitizes strings for safe display in the CLI.
    Prevents terminal injection (ANSI escapes, control characters, RTL overrides).
    """
    
    # Matches ANSI escape sequences
    ANSI_ESCAPE_PATTERN = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
    
    # Matches dangerous control characters (0x00-0x1F, 0x7F) excluding safe ones like \n, \t
    CONTROL_CHAR_PATTERN = re.compile(r'[\x00-\x08\x0b-\x0c\x0e-\x1f\x7f]')
    
    # Matches Right-to-Left (RTL) and other bidirectional control characters
    # LRM, RLM, LRE, RLE, PDF, LRO, RLO, LRI, RLI, FSI, PDI
    BIDI_PATTERN = re.compile(r'[\u200e\u200f\u202a-\u202e\u2066-\u2069]')

    @classmethod
    def sanitize(cls, text: str) -> str:
        if not isinstance(text, str):
            return str(text)
            
        # Strip ANSI escapes
        clean_text = cls.ANSI_ESCAPE_PATTERN.sub('', text)
        
        # Replace dangerous control chars with a placeholder
        clean_text = cls.CONTROL_CHAR_PATTERN.sub('', clean_text)
        
        # Strip BiDi overrides
        clean_text = cls.BIDI_PATTERN.sub('', clean_text)
        
        return clean_text
