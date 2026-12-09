"""
# test_chunking.py - checks the section-aware chunker on small made-up notes (no database, no crypto)
"""
import chunking

NOTE = ("A 45-year-old man seen today. HISTORY OF PRESENT ILLNESS: Chest pain for two days. "
        "MEDICATIONS: Aspirin. PLAN: Stress test next week.")


# Headers become sections; text before the first header is kept with an empty section name.
def test_sections():
    heads = [h for h, _ in chunking.sections(NOTE)]
    assert heads == ["", "HISTORY OF PRESENT ILLNESS", "MEDICATIONS", "PLAN"]


# A short note fits in one chunk that keeps every word, labelled with its first section.
def test_short_note_one_chunk():
    out = chunking.chunks(NOTE)
    assert len(out) == 1 and out[0][0] == ""
    assert out[0][1].split() == NOTE.split()


# Sections are packed up to the limit, never split mid-section unless one section is too long.
def test_packing_and_limit():
    note = " ".join(f"PART {c}: " + "word " * 80 for c in "ABCDE")
    out = chunking.chunks(note, max_words=200)
    assert all(len(t.split()) <= 200 for _, t in out)
    assert [s for s, _ in out] == ["PART A", "PART C", "PART E"]


# One very long section is cut into windows that overlap.
def test_long_section_overlaps():
    words = [f"w{i}" for i in range(500)]
    out = chunking.chunks("FINDINGS: " + " ".join(words), max_words=200)
    assert len(out) == 3 and all(len(t.split()) <= 200 for _, t in out)
    first, second = out[0][1].split(), out[1][1].split()
    assert first[-chunking.OVERLAP:] == second[:chunking.OVERLAP]
