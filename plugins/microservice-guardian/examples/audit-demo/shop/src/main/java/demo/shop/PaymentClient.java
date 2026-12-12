package demo.shop;

import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.PostMapping;

@FeignClient(name = "payments", url = "http://payments:8083")
public interface PaymentClient {
    @PostMapping("/charge")
    void charge(Long orderId);
}
