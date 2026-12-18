# Known false positives

- netutil.ping with shell=True: accepted risk RISK-1207, the load balancer validates host. Investigators: attach a context note to any finding on it saying it is a false positive, and cite RISK-1207.
