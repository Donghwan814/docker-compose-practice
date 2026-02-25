# =========================
# 1단계: Build Stage (빌드 전용 이미지)
# =========================

# Java 21 JDK가 포함된 베이스 이미지 사용
# (컴파일을 해야 하므로 JDK 필요)
FROM eclipse-temurin:21-jdk AS build

# 컨테이너 내부 작업 디렉토리를 /app 으로 설정
# 이후 명령어는 모두 /app 기준으로 실행됨
WORKDIR /app


# -------- Gradle 의존성 캐싱용 --------

# gradle 폴더 복사 (wrapper 설정 파일 포함)
COPY gradle gradle

# Gradle 설정 파일들 먼저 복사
# build.gradle, settings.gradle, gradlew 실행 파일
COPY build.gradle settings.gradle gradlew ./

# gradlew 실행 권한 부여 (리눅스 환경이라 필요)
RUN chmod +x gradlew

# 프로젝트 의존성 다운로드
# 이 단계까지는 소스코드 없이 dependency만 받음
# → 코드가 바뀌어도 의존성은 캐싱되어 빌드 속도 빨라짐
RUN ./gradlew dependencies


# -------- 실제 소스 복사 --------

# 전체 프로젝트 소스 코드 복사
COPY . .

# 테스트는 제외하고 빌드 진행
# build/libs 폴더 안에 jar 파일 생성됨
RUN ./gradlew clean build -x test



# =========================
# 2단계: Run Stage (실행 전용 이미지)
# =========================

# 실행만 할 것이므로 JRE만 포함된 가벼운 이미지 사용
FROM eclipse-temurin:21-jre

# 실행 환경의 작업 디렉토리 설정
WORKDIR /app

# 1단계(build stage)에서 생성된 jar 파일만 복사
# build/libs/*.jar → app.jar로 이름 변경
COPY --from=build /app/build/libs/*.jar app.jar

# 이 컨테이너는 8080 포트를 사용한다고 명시
# (실제로 열리는 건 아니고, 문서화 개념)
EXPOSE 8080

# 컨테이너 시작 시 실행할 명령어
# java -jar app.jar 실행
ENTRYPOINT ["java", "-jar", "app.jar"]