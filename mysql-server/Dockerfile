FROM mysql:8.0

# 한국 시간 설정
ENV TZ=Asia/Seoul

# 우리가 만든 한글 설정 파일을 컨테이너 안으로 덮어쓰기
COPY ./my.cnf /etc/mysql/conf.d/my.cnf