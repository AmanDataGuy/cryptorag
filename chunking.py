"""
# chunking.py - cut a clinical note into chunks along its section headers (HISTORY:, PLAN:, ...)

- chunks(): split at ALL-CAPS "HEADER:" labels, then pack whole sections into chunks of at most MAX_WORDS words;
  a section longer than that is cut into windows that overlap by OVERLAP words. Returns [(section, text)].
- context_line(): the short "specialty | title | section" line put in front of a chunk when embedding it.
- Section-based splitting of clinical notes follows CLI-RAG (papers/ref_2025_cli-rag-clinical-chunking.pdf).
- Used by ingest.py and eval.py.
"""
import re

MAX_WORDS = 200   # about 270 tokens, leaves room under the embedding model's 512-token limit
OVERLAP = 30
HEADER = re.compile(r"(?<![A-Za-z])([A-Z][A-Z /&,()-]{2,60}):")


# Split a note into (header, text) sections; text before the first header gets header "".
def sections(text):
    parts = HEADER.split(text)
    pairs = [("", parts[0])] + [(parts[i].strip(), f"{parts[i].strip()}: {parts[i + 1].strip()}")
                                for i in range(1, len(parts) - 1, 2)]
    return [(head, body.strip()) for head, body in pairs if body.strip()]


# Pack sections into chunks of at most max_words words, labelled with the first section in each chunk.
def chunks(text, max_words=MAX_WORDS):
    out, cur, section = [], [], ""
    for head, body in sections(text):
        words = body.split()
        if cur and len(cur) + len(words) > max_words:
            out.append((section, " ".join(cur)))
            cur = []
        if not cur:
            section = head
        while len(words) > max_words:  # one long section: overlapping windows
            out.append((head, " ".join(words[:max_words])))
            words = words[max_words - OVERLAP:]
        cur += words
    if cur:
        out.append((section, " ".join(cur)))
    return out


# The line put in front of a chunk before embedding, so the chunk "knows" which note and section it is from.
def context_line(specialty, title, section):
    return f"{specialty} | {title} | {section}"
