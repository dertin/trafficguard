use actix_web::{App, HttpServer, web};
use traffic_guard::{
    Config, InboundPolicy, Quota,
    inbound::{InboundHandle, actix::RateLimit},
};
#[actix_web::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let orders = "orders";
    let config = Config::builder()
        .inbound(InboundPolicy::new(orders).quota(Quota::local_per_second(10)))
        .build()?;
    let guard = InboundHandle::new(config)?;
    let orders_limit = guard.policy(orders)?;
    let server = HttpServer::new(move || {
        App::new()
            .service(
                web::resource("/orders/{id}")
                    .wrap(RateLimit::new(orders_limit.clone()))
                    .route(web::get().to(async || "order")),
            )
            .route("/healthz", web::get().to(async || "ok"))
    })
    .workers(4)
    .bind("127.0.0.1:0")?;
    println!("Listening on {}", server.addrs()[0]);
    server.run().await?;
    Ok(())
}
