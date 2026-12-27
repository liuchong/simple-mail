FROM rust:bookworm AS builder
WORKDIR build
COPY Cargo.toml Cargo.lock LICENSE ./
COPY src ./src
RUN cargo build --locked --release --bins

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && apt-get clean
WORKDIR mail
COPY LICENSE ./
COPY --from=builder build/target/release/simple-mail-server build/target/release/simple-mail ./
ENV SMTP_BIND=0.0.0.0:2525 API_BIND=0.0.0.0:8080 \
    IMAP_BIND=127.0.0.1:1143 POP3_BIND=127.0.0.1:1110 \
    SUBMISSION_BIND=127.0.0.1:2587 SUBMISSION_TLS_BIND=127.0.0.1:2465 \
    IMAPS_BIND=127.0.0.1:1993 POP3S_BIND=127.0.0.1:1995
EXPOSE 2525 8080
USER nobody
ENTRYPOINT ["./simple-mail-server"]
