FROM debian:bookworm-slim

# Install dependencies (Debian bookworm has Python 3.11)
RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    python3-venv \
    git \
    libssl-dev \
    libffi-dev \
    build-essential \
    libpython3-dev \
    && rm -rf /var/lib/apt/lists/*

# Create cowrie user
RUN useradd -m -s /bin/bash cowrie

# Clone cowrie
WORKDIR /home/cowrie
RUN git clone --depth 1 https://github.com/cowrie/cowrie.git cowrie-git

# Setup virtual environment and install dependencies INCLUDING cowrie itself
WORKDIR /home/cowrie/cowrie-git
RUN python3 -m venv cowrie-env && \
    . cowrie-env/bin/activate && \
    pip install --upgrade pip && \
    pip install -r requirements.txt && \
    pip install -e .

# Set environment variables
ENV PATH=/home/cowrie/cowrie-git/cowrie-env/bin:$PATH
ENV PYTHONPATH=/home/cowrie/cowrie-git/src
ENV PYTHONUNBUFFERED=1

# Copy configuration files
COPY cowrie.cfg /home/cowrie/cowrie-git/etc/cowrie.cfg
COPY userdb.txt /home/cowrie/cowrie-git/etc/userdb.txt

# Create necessary directories and regenerate dropin cache
RUN mkdir -p /home/cowrie/cowrie-git/var/log/cowrie \
    /home/cowrie/cowrie-git/var/lib/cowrie/downloads \
    /home/cowrie/cowrie-git/var/lib/cowrie/tty \
    /home/cowrie/cowrie-git/var/run && \
    . /home/cowrie/cowrie-git/cowrie-env/bin/activate && \
    python3 /home/cowrie/cowrie-git/bin/regen-dropin.cache && \
    chown -R cowrie:cowrie /home/cowrie

# Expose SSH port
EXPOSE 2222

# Switch to cowrie user
USER cowrie
WORKDIR /home/cowrie/cowrie-git

# Start cowrie using shell script to activate venv first
CMD ["/bin/bash", "-c", "source /home/cowrie/cowrie-git/cowrie-env/bin/activate && twistd -n --umask=0022 --pidfile= cowrie"]
