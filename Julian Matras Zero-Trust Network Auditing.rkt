#lang racket

;PACKET
(struct packet
  (id payload port security-level history)
  #:transparent)

;RESULT TYPES
(struct success (packet) #:transparent)
(struct failure (reason) #:transparent)

;STATEFUL RESULT
(define (make-sr result audit-state)
  (cons result audit-state))

(define sr-result car)
(define sr-state cdr)

;MONAD OPERATIONS

;Packet -> StatefulResult
(define (return pkt)
  (make-sr (success pkt) '()))

;StatefulResult -> (Packet -> StatefulResult) -> StatefulResult
(define (bind sr node)
  (match (sr-result sr)
    ;propagate failures automatically
    [(failure _)
     sr]

    ;continue pipeline
    [(success pkt)

     (define next (node pkt))

     ;merge audit states
     (make-sr
      (sr-result next)
      (append
       (sr-state sr)
       (sr-state next)))]))

;HOME initial node
;Packet -> Result (success packet)
(define (home pkt)
  (make-sr
   (success pkt)
   '(home)))

;FIREWALL with only ports 80 and 443
;Packet -> Result (success packet) or (failure 'firewall-blocked)
(define (firewall pkt)
  (if (member (packet-port pkt)
              `(80 443))
      (make-sr
       (success pkt)
       '(firewall))

      (make-sr
       (failure 'firewall-blocked)
       '(firewall))))

;VPN, prepend "ENC-", security-level +1
;Packet -> Result (success packet)
(define (vpn pkt)
  (define updated
    (struct-copy packet pkt
                 [payload
                  (string-append
                   "ENC-"
                   (packet-payload pkt))]

                 [security-level
                  (+ 1
                   (packet-security-level pkt))]))
  (make-sr
   (success updated)
   '(vpn)))

;VAULT, add 'vault to beginning of history, security-level +1
;Packet->Result (success packet)
(define (vault pkt)
  (define updated
    (struct-copy packet pkt
                 [history
                  (cons 'vault
                        (packet-history pkt))]
                 [security-level
                  (+ 1
                   (packet-security-level pkt))]))
  (make-sr
   (success updated)
   '(vault)))

;PROXY, fail if history contains 'vault
;Packet -> Result (success packet) or (failure 'zero-trust-violation)
(define (proxy pkt)
  (if (member 'vault
              (packet-history pkt))
      (make-sr
       (failure 'zero-trust-violation)
       '(proxy))
      (make-sr
       (success pkt)
       '(proxy))))

;TERMINAL, requires security-level >= 2
;Packet -> Result (success p) or (failure 'insufficient-clearance)
(define (terminal pkt)
  (if (>= (packet-security-level pkt)
          2)
      (make-sr
       (success pkt)
       '(terminal))
      (make-sr
       (failure 'insufficient-clearance)
       '(terminal))))

;AUDIT EXECUTION
(define (audit-path pkt nodes)
  (foldl
   (lambda (node acc)
     (bind acc node))
   (return pkt)
   nodes))

;SCENARIO A, perfect run, Home -> VPN -> Vault -> Terminal
(displayln "===== Scenario A =====")
(define packet-A
  (packet 1 "data" 443 0 '()))
(define scenario-A
  (audit-path
   packet-A
   (list
    home
    vpn
    vault
    terminal)))
(displayln scenario-A)
(newline)

;SCENARIO B, Zero-Trust Breach, Home -> Vault -> Proxy
(displayln "===== Scenario B =====")
(define packet-B
  (packet 2 "secret" 90 0 '()))
(define scenario-B
  (audit-path
   packet-B
   (list
    home
    vault
    proxy)))
(displayln scenario-B)
(newline)

;SCENARIO C, Short-Circuit, Home -> Firewall(FAIL) -> VPN -> Vault
(displayln "===== Scenario C =====")
(define packet-C
  (packet 3 "data" 21 0 '()))
(define scenario-C
  (audit-path
   packet-C
   (list
    home
    firewall
    vpn
    vault)))
(displayln scenario-C)
(newline)

;SCENDARIO D, Quasi-Onion Router, Home -> Firewall -> Proxy -> VPN -> Proxy -> Vault -> VPN -> Terminal
(displayln "===== Scenario D =====")
(define packet-D
  (packet 4 "data" 443 0 '()))
(define scenario-D
  (audit-path
   packet-D
   (list
    home
    firewall
    proxy
    vpn
    proxy
    vault
    vpn
    terminal)))
(displayln scenario-D)
(newline)

