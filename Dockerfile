FROM python:3.9-slim

WORKDIR /app

# Install Java for Spark
RUN apt-get update && apt-get install -y \
    wget \
    openjdk-11-jdk-headless \
    && rm -rf /var/lib/apt/lists/*

ENV JAVA_HOME=/usr/lib/jvm/java-11-openjdk-amd64
ENV PATH=$PATH:$JAVA_HOME/bin

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /app/data
RUN mkdir -p /app/static

EXPOSE 8050

CMD ["python", "app_enhanced.py"]