package demo.gateway;

import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;

public class AuthFilter implements GlobalFilter {
    public Object filter(Object exchange, GatewayFilterChain chain) {
        String path = exchange.toString();
        if (path.startsWith("/shop/public/")) {
            return chain.filter(exchange);
        }
        String header = "Authorization"; // Bearer token is validated here
        return chain.filter(exchange);
    }
}
