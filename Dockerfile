# Môi trường chạy cô lập cho pipeline giám sát CT Log (chỉ đọc dữ liệu công khai)
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONUTF8=1
WORKDIR /app

COPY requirements-lock.txt .
RUN pip install --no-cache-dir -r requirements-lock.txt

COPY . .

# Mặc định chạy bộ kiểm thử; xem README để chạy các bước khác
CMD ["python", "-m", "pytest", "tests", "-q", "-p", "no:cacheprovider"]
