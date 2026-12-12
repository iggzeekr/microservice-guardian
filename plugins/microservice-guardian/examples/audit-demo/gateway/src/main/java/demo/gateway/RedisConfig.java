package demo.gateway;

public class RedisConfig {
    // "localhost" in a comment is ignored
    Object factory() {
        return new LettuceConnectionFactory("localhost", 6379);
    }

    @org.springframework.beans.factory.annotation.Value("${redis.host:localhost}")
    String configurable;
}
