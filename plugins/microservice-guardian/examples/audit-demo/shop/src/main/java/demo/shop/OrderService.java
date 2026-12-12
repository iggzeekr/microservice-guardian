package demo.shop;

import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class OrderService {
    private final PaymentClient paymentClient;
    private final KafkaTemplate<String, String> kafkaTemplate;
    private final OrderRepository repository;

    public OrderService(PaymentClient paymentClient, KafkaTemplate<String, String> kafkaTemplate, OrderRepository repository) {
        this.paymentClient = paymentClient;
        this.kafkaTemplate = kafkaTemplate;
        this.repository = repository;
    }

    @Transactional
    public void placeOrder(Long id) {
        repository.save(id);
        paymentClient.charge(id);
    }

    @Transactional
    public void announce(Long id) {
        repository.save(id);
        kafkaTemplate.send("orders", String.valueOf(id));
    }

    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void chargeOutside(Long id) {
        paymentClient.charge(id);
    }

    @Transactional
    public void localOnly(Long id) {
        repository.save(id);
        // paymentClient.charge(id) is only mentioned in a comment
    }
}
