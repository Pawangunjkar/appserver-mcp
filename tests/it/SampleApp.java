package com.example.sample;

import java.util.ArrayList;
import java.util.List;

public class SampleApp {
    private volatile int heartbeat = 0;
    private String password = "SuperSecretSamplePassword";
    private final List<String> items = new ArrayList<>();
    private volatile boolean lateLoaded = false;

    public static void main(String[] args) throws Exception {
        SampleApp app = new SampleApp();
        app.items.add("item-1");
        app.items.add("item-2");
        Thread worker = new Thread(app::runLoop, "sample-worker");
        worker.setDaemon(false);
        worker.start(); SecondWorker.start(app); // same line: keeps breakpoint line numbers stable
        worker.join();
    }

    private void runLoop() {
        long start = System.currentTimeMillis();
        while (true) {
            try {
                heartbeat++;
                process(heartbeat, "acme-customer-" + (heartbeat % 5));
                if (heartbeat % 10 == 0) {
                    triggerHandledException();
                }
                if (!lateLoaded && (System.currentTimeMillis() - start) >= 3000) {
                    lateLoaded = true;
                    LateClass.ping(heartbeat);
                }
                if (heartbeat % 5 == 0) {
                    System.out.println("HEARTBEAT=" + heartbeat);
                    System.out.flush();
                }
                Thread.sleep(200);
            } catch (InterruptedException ie) {
                break;
            } catch (Exception ignored) {
                // keep running
            }
        }
    }

    public int process(int orderId, String customer) {
        String localSecret = password;
        int qty = items.size();
        int total = (orderId * 10) + qty;
        if (localSecret.isEmpty() || customer == null) {
            return 0;
        }
        return total;
    }

    private void triggerHandledException() {
        try {
            String s = null;
            s.length();
        } catch (NullPointerException npe) {
            // caught inside com.example.sample
        }
    }
}

class LateClass {
    static int ping(int v) {
        return v + 1;
    }
}

/** A second thread calling process(), so two threads can hit the same breakpoint. */
class SecondWorker {
    static void start(SampleApp app) {
        Thread t = new Thread(() -> {
            int n = 0;
            while (true) {
                try {
                    n++;
                    app.process(1000 + n, "second-customer");
                    if (n % 5 == 0) {
                        System.out.println("HEARTBEAT2=" + n);
                        System.out.flush();
                    }
                    Thread.sleep(200);
                } catch (InterruptedException ie) {
                    break;
                }
            }
        }, "sample-worker-2");
        t.setDaemon(true);
        t.start();
    }
}
