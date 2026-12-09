# App image: Python + the Charm crypto library (needs GMP and the PBC pairing library) + the RAG stack.
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends build-essential libgmp-dev libssl-dev flex bison wget ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# PBC has no Debian package, so build it from source (as Charm's install guide does).
RUN wget -q https://crypto.stanford.edu/pbc/files/pbc-0.5.14.tar.gz && tar xzf pbc-0.5.14.tar.gz \
    && cd pbc-0.5.14 && ./configure -q && make -s && make -s install && ldconfig && cd .. && rm -rf pbc-0.5.14*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Download the embedding model at build time so the app starts offline.
RUN python -c "from fastembed import TextEmbedding; TextEmbedding('BAAI/bge-small-en-v1.5')" && chmod -R a+rwX /tmp/fastembed_cache

COPY . .
CMD ["streamlit", "run", "app.py", "--server.address=0.0.0.0", "--server.headless=true"]
