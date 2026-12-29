FROM ghcr.io/context-dot-dev/blood-browser:latest

ENV PORT=9222
ENV BLOOD_BROWSER_NO_UPDATE_NOTIFIER=1

EXPOSE 9222

# Bind to 0.0.0.0 on Cloud Run / Docker internal network; protect with
# BLOOD_BROWSER_TOKEN (the binary reads it natively as the Bearer token).
# Never pass GEMINI_API_KEY, NVIDIA_API_KEY, or cloud secrets to this container.
ENTRYPOINT ["sh", "-c", "exec blood-browser serve --host 0.0.0.0 --port ${PORT:-9222}"]
