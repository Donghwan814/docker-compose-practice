FROM nginx:latest

# 한국 시간 설정
ENV TZ=Asia/Seoul

# 우리가 만든 설정 파일로 기존 Nginx 기본 설정 덮어쓰기
COPY nginx.conf /etc/nginx/nginx.conf