//! deVirgo binary entry point for distributed prover nodes

use devirgo::distributed::{MasterConfig, MasterNode, Worker, WorkerConfig};
use std::env;

fn main() {
    println!("deVirgo - Distributed Zero-Knowledge Prover");
    println!("Usage: devirgo [master|worker] [config]");

    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        println!("Please specify 'master' or 'worker' mode");
        return;
    }

    match args[1].as_str() {
        "master" => {
            println!("Starting master node...");
            let config = MasterConfig::default();
            let master = MasterNode::new(config);
            println!(
                "Master node initialized with {} workers capacity",
                master.num_workers()
            );
        }
        "worker" => {
            println!("Starting worker node...");
            let config = WorkerConfig::default();
            let worker = Worker::new(config);
            println!("Worker node {} initialized", worker.id());
        }
        _ => {
            println!("Unknown mode: {}", args[1]);
        }
    }
}
