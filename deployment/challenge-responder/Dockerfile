FROM python:3.12-alpine
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY responder.py /app/responder.py
USER nobody
EXPOSE 80
CMD ["python", "/app/responder.py"]
