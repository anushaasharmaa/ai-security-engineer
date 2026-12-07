# INTENTIONALLY INSECURE DEMO DOCKERFILE - DO NOT USE.
# Planted misconfigurations for Checkov: no non-root USER, no HEALTHCHECK,
# ADD instead of COPY.
FROM python:3.12-slim
WORKDIR /app
ADD . /app
RUN pip install --no-cache-dir -r requirements.txt
EXPOSE 5000
CMD ["python", "app.py"]
