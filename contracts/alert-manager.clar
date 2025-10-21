;; Alert Manager Contract
;; Manage security alerts and emergency notifications

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u200))
(define-constant ERR_NOT_FOUND (err u201))
(define-constant ERR_INVALID_PARAMS (err u202))
(define-constant ERR_ALREADY_EXISTS (err u203))
(define-constant ERR_CONTACT_LIMIT_REACHED (err u204))
(define-constant ERR_ALERT_ALREADY_PROCESSED (err u205))
(define-constant ERR_ESCALATION_ACTIVE (err u206))

;; Alert types
(define-constant ALERT_SECURITY_BREACH u1)
(define-constant ALERT_FIRE u2)
(define-constant ALERT_MEDICAL u3)
(define-constant ALERT_GAS_LEAK u4)
(define-constant ALERT_INTRUSION u5)
(define-constant ALERT_SYSTEM_FAILURE u6)
(define-constant ALERT_LOW_BATTERY u7)
(define-constant ALERT_MAINTENANCE u8)

;; Alert priorities
(define-constant PRIORITY_LOW u1)
(define-constant PRIORITY_NORMAL u2)
(define-constant PRIORITY_HIGH u3)
(define-constant PRIORITY_CRITICAL u4)
(define-constant PRIORITY_EMERGENCY u5)

;; Alert status
(define-constant STATUS_PENDING u1)
(define-constant STATUS_ACKNOWLEDGED u2)
(define-constant STATUS_IN_PROGRESS u3)
(define-constant STATUS_RESOLVED u4)
(define-constant STATUS_ESCALATED u5)
(define-constant STATUS_CANCELLED u6)

;; Contact types
(define-constant CONTACT_OWNER u1)
(define-constant CONTACT_FAMILY u2)
(define-constant CONTACT_EMERGENCY u3)
(define-constant CONTACT_SECURITY u4)
(define-constant CONTACT_MAINTENANCE u5)

;; Notification methods
(define-constant NOTIFY_SMS u1)
(define-constant NOTIFY_EMAIL u2)
(define-constant NOTIFY_CALL u3)
(define-constant NOTIFY_PUSH u4)
(define-constant NOTIFY_ALL u5)

;; Data Variables
(define-data-var next-alert-id uint u1)
(define-data-var next-contact-id uint u1)
(define-data-var next-escalation-id uint u1)
(define-data-var total-alerts uint u0)
(define-data-var total-contacts uint u0)
(define-data-var contract-enabled bool true)
(define-data-var global-mute bool false)

;; Alert records
(define-map alerts
    uint ;; alert-id
    {
        alert-type: uint,
        priority: uint,
        status: uint,
        title: (string-ascii 100),
        description: (string-ascii 500),
        source-sensor: (optional uint),
        location: (string-ascii 100),
        created-by: principal,
        created-at: uint,
        acknowledged-by: (optional principal),
        acknowledged-at: (optional uint),
        resolved-by: (optional principal),
        resolved-at: (optional uint),
        resolution-notes: (optional (string-ascii 300)),
        escalation-count: uint,
        last-escalation: (optional uint),
        notification-attempts: uint,
        successful-notifications: uint,
        response-time: (optional uint),
        false-alarm: bool,
        external-reference: (optional (string-ascii 100))
    }
)

;; Emergency contacts
(define-map emergency-contacts
    uint ;; contact-id
    {
        contact-name: (string-ascii 100),
        contact-type: uint,
        phone-number: (string-ascii 20),
        email: (optional (string-ascii 100)),
        priority: uint, ;; 1-5, 1 being highest priority
        notification-methods: (list 5 uint), ;; Which methods to use
        active: bool,
        primary-contact: bool,
        business-hours-only: bool,
        time-zone: (string-ascii 10),
        language: (string-ascii 20),
        special-instructions: (optional (string-ascii 200)),
        last-contacted: (optional uint),
        contact-attempts: uint,
        successful-contacts: uint,
        response-rate: uint, ;; Percentage
        added-by: principal,
        added-at: uint,
        verified: bool,
        verification-date: (optional uint)
    }
)

;; Alert escalation rules
(define-map escalation-rules
    uint ;; escalation-id
    {
        alert-type: uint,
        priority-threshold: uint,
        time-delay: uint, ;; Minutes before escalation
        escalation-contacts: (list 10 uint), ;; Contact IDs to escalate to
        auto-escalate: bool,
        escalation-message: (string-ascii 300),
        max-escalations: uint,
        escalation-interval: uint, ;; Minutes between escalations
        require-acknowledgment: bool,
        call-authorities: bool,
        authority-delay: uint, ;; Minutes before calling authorities
        active: bool,
        created-by: principal,
        created-at: uint,
        last-used: (optional uint),
        usage-count: uint
    }
)

;; Notification templates
(define-map notification-templates
    { alert-type: uint, priority: uint }
    {
        sms-template: (string-ascii 160), ;; SMS character limit
        email-subject: (string-ascii 100),
        email-body: (string-ascii 1000),
        voice-message: (string-ascii 300),
        push-title: (string-ascii 50),
        push-body: (string-ascii 200),
        urgency-indicators: (string-ascii 50), ;; "URGENT", "CRITICAL", etc.
        custom-sound: (optional (string-ascii 50)),
        repeat-interval: uint, ;; Minutes
        max-repeats: uint,
        template-active: bool
    }
)

;; Alert history and analytics
(define-map alert-statistics
    uint ;; day (timestamp / 86400)
    {
        total-alerts: uint,
        alerts-by-type: (string-ascii 200), ;; JSON-like string
        alerts-by-priority: (string-ascii 100),
        average-response-time: uint, ;; Minutes
        escalation-rate: uint, ;; Percentage
        false-alarm-rate: uint, ;; Percentage
        successful-notification-rate: uint,
        most-active-sensor: (optional uint),
        peak-alert-hour: uint,
        contacts-reached: uint,
        authorities-called: uint,
        system-downtime: uint ;; Minutes
    }
)

;; User alert preferences
(define-map user-preferences
    principal
    {
        notification-methods: (list 5 uint),
        quiet-hours-start: uint, ;; Hour of day (0-23)
        quiet-hours-end: uint,
        quiet-hours-enabled: bool,
        priority-threshold: uint, ;; Only alert for this priority and above
        alert-frequency-limit: uint, ;; Max alerts per hour
        custom-ringtone: (optional (string-ascii 50)),
        vibration-enabled: bool,
        location-based-alerts: bool,
        alert-categories: (list 10 uint), ;; Which alert types to receive
        backup-contacts: (list 5 uint), ;; Contact IDs for backup
        emergency-bypass: bool, ;; Bypass quiet hours for emergencies
        vacation-mode: bool,
        vacation-delegate: (optional principal)
    }
)

;; Active escalations tracking
(define-map active-escalations
    uint ;; alert-id
    {
        escalation-level: uint,
        next-escalation-time: uint,
        contacts-notified: (list 20 uint),
        authorities-notified: bool,
        escalation-rule-id: uint,
        started-by: principal,
        started-at: uint,
        last-attempt: uint,
        attempt-count: uint,
        success-count: uint,
        next-contacts: (list 10 uint),
        escalation-reason: (string-ascii 200)
    }
)

;; Notification delivery log
(define-map notification-log
    { alert-id: uint, contact-id: uint, method: uint }
    {
        sent-at: uint,
        delivered: bool,
        delivery-time: (optional uint),
        failure-reason: (optional (string-ascii 100)),
        retry-count: uint,
        response-received: bool,
        response-time: (optional uint),
        response-content: (optional (string-ascii 200)),
        cost: (optional uint), ;; Cost in cents
        provider: (optional (string-ascii 50))
    }
)

;; Private Functions

;; Calculate alert priority score
(define-private (calculate-priority-score (alert-type uint) (sensor-reading uint))
    (let 
        (
            (base-score (if (is-eq alert-type ALERT_FIRE) u100
                       (if (is-eq alert-type ALERT_GAS_LEAK) u95
                       (if (is-eq alert-type ALERT_MEDICAL) u90
                       (if (is-eq alert-type ALERT_INTRUSION) u80 u50)))))
            (reading-modifier (/ sensor-reading u10))
        )
        (+ base-score reading-modifier)
    )
)

;; Determine priority from score
(define-private (score-to-priority (score uint))
    (if (>= score u90) PRIORITY_EMERGENCY
    (if (>= score u75) PRIORITY_CRITICAL
    (if (>= score u60) PRIORITY_HIGH
    (if (>= score u40) PRIORITY_NORMAL PRIORITY_LOW))))
)

;; Validate contact type
(define-private (valid-contact-type (contact-type uint))
    (and (>= contact-type u1) (<= contact-type u5))
)

;; Validate alert type
(define-private (valid-alert-type (alert-type uint))
    (and (>= alert-type u1) (<= alert-type u8))
)

;; Check if user can manage alerts
(define-private (can-manage-alerts (user principal))
    (or (is-eq user CONTRACT_OWNER)
        (match (map-get? user-preferences user)
            preferences true
            false
        )
    )
)

;; Update alert statistics
(define-private (update-alert-stats (alert-type uint) (priority uint))
    (let 
        (
            (today (/ stacks-block-height u144)) ;; Approximate day
            (current-stats (default-to {
                total-alerts: u0,
                alerts-by-type: "",
                alerts-by-priority: "",
                average-response-time: u0,
                escalation-rate: u0,
                false-alarm-rate: u0,
                successful-notification-rate: u0,
                most-active-sensor: none,
                peak-alert-hour: u12,
                contacts-reached: u0,
                authorities-called: u0,
                system-downtime: u0
            } (map-get? alert-statistics today)))
        )
        (map-set alert-statistics today
            (merge current-stats {
                total-alerts: (+ (get total-alerts current-stats) u1)
            })
        )
    )
)

;; Check if within quiet hours
(define-private (is-quiet-hours (user principal))
    (match (map-get? user-preferences user)
        preferences
            (if (get quiet-hours-enabled preferences)
                (let 
                    (
                        (current-hour (mod (/ stacks-block-height u6) u24)) ;; Approximate hour
                        (start-hour (get quiet-hours-start preferences))
                        (end-hour (get quiet-hours-end preferences))
                    )
                    (if (< start-hour end-hour)
                        (and (>= current-hour start-hour) (< current-hour end-hour))
                        (or (>= current-hour start-hour) (< current-hour end-hour))
                    )
                )
                false
            )
        false
    )
)

;; Public Functions

;; Create a new alert
(define-public (create-alert
    (alert-type uint)
    (title (string-ascii 100))
    (description (string-ascii 500))
    (location (string-ascii 100))
    (source-sensor (optional uint))
    (sensor-reading uint)
)
    (let 
        (
            (alert-id (var-get next-alert-id))
            (priority-score (calculate-priority-score alert-type sensor-reading))
            (priority (score-to-priority priority-score))
        )
        (asserts! (var-get contract-enabled) (err u999))
        (asserts! (valid-alert-type alert-type) ERR_INVALID_PARAMS)
        (asserts! (> (len title) u0) ERR_INVALID_PARAMS)
        (asserts! (> (len description) u0) ERR_INVALID_PARAMS)
        
        (map-set alerts alert-id {
            alert-type: alert-type,
            priority: priority,
            status: STATUS_PENDING,
            title: title,
            description: description,
            source-sensor: source-sensor,
            location: location,
            created-by: tx-sender,
            created-at: stacks-block-height,
            acknowledged-by: none,
            acknowledged-at: none,
            resolved-by: none,
            resolved-at: none,
            resolution-notes: none,
            escalation-count: u0,
            last-escalation: none,
            notification-attempts: u0,
            successful-notifications: u0,
            response-time: none,
            false-alarm: false,
            external-reference: none
        })
        
        (var-set next-alert-id (+ alert-id u1))
        (var-set total-alerts (+ (var-get total-alerts) u1))
        (update-alert-stats alert-type priority)
        
        (ok { alert-id: alert-id, priority: priority, priority-score: priority-score })
    )
)

;; Add emergency contact
(define-public (add-emergency-contact
    (contact-name (string-ascii 100))
    (contact-type uint)
    (phone-number (string-ascii 20))
    (email (optional (string-ascii 100)))
    (priority uint)
    (notification-methods (list 5 uint))
    (primary-contact bool)
)
    (let 
        (
            (contact-id (var-get next-contact-id))
        )
        (asserts! (var-get contract-enabled) (err u999))
        (asserts! (> (len contact-name) u0) ERR_INVALID_PARAMS)
        (asserts! (valid-contact-type contact-type) ERR_INVALID_PARAMS)
        (asserts! (> (len phone-number) u5) ERR_INVALID_PARAMS)
        (asserts! (and (>= priority u1) (<= priority u5)) ERR_INVALID_PARAMS)
        (asserts! (< (var-get total-contacts) u50) ERR_CONTACT_LIMIT_REACHED)
        
        (map-set emergency-contacts contact-id {
            contact-name: contact-name,
            contact-type: contact-type,
            phone-number: phone-number,
            email: email,
            priority: priority,
            notification-methods: notification-methods,
            active: true,
            primary-contact: primary-contact,
            business-hours-only: false,
            time-zone: "UTC",
            language: "en",
            special-instructions: none,
            last-contacted: none,
            contact-attempts: u0,
            successful-contacts: u0,
            response-rate: u0,
            added-by: tx-sender,
            added-at: stacks-block-height,
            verified: false,
            verification-date: none
        })
        
        (var-set next-contact-id (+ contact-id u1))
        (var-set total-contacts (+ (var-get total-contacts) u1))
        
        (ok contact-id)
    )
)

;; Configure escalation rule
(define-public (configure-escalation
    (alert-type uint)
    (priority-threshold uint)
    (time-delay uint)
    (escalation-contacts (list 10 uint))
    (auto-escalate bool)
    (call-authorities bool)
    (authority-delay uint)
)
    (let 
        (
            (escalation-id (var-get next-escalation-id))
        )
        (asserts! (var-get contract-enabled) (err u999))
        (asserts! (can-manage-alerts tx-sender) ERR_UNAUTHORIZED)
        (asserts! (valid-alert-type alert-type) ERR_INVALID_PARAMS)
        (asserts! (and (>= priority-threshold u1) (<= priority-threshold u5)) ERR_INVALID_PARAMS)
        (asserts! (> (len escalation-contacts) u0) ERR_INVALID_PARAMS)
        
        (map-set escalation-rules escalation-id {
            alert-type: alert-type,
            priority-threshold: priority-threshold,
            time-delay: time-delay,
            escalation-contacts: escalation-contacts,
            auto-escalate: auto-escalate,
            escalation-message: "Security alert requires immediate attention",
            max-escalations: u3,
            escalation-interval: u15, ;; 15 minutes default
            require-acknowledgment: (>= priority-threshold PRIORITY_HIGH),
            call-authorities: call-authorities,
            authority-delay: authority-delay,
            active: true,
            created-by: tx-sender,
            created-at: stacks-block-height,
            last-used: none,
            usage-count: u0
        })
        
        (var-set next-escalation-id (+ escalation-id u1))
        
        (ok escalation-id)
    )
)

;; Send notification for alert
(define-public (send-notification
    (alert-id uint)
    (contact-ids (list 10 uint))
    (notification-method uint)
    (custom-message (optional (string-ascii 300)))
)
    (let 
        (
            (alert (unwrap! (map-get? alerts alert-id) ERR_NOT_FOUND))
            (updated-alert (merge alert {
                notification-attempts: (+ (get notification-attempts alert) u1),
                successful-notifications: (+ (get successful-notifications alert) u1)
            }))
        )
        (asserts! (var-get contract-enabled) (err u999))
        (asserts! (can-manage-alerts tx-sender) ERR_UNAUTHORIZED)
        (asserts! (not (var-get global-mute)) ERR_INVALID_PARAMS)
        (asserts! (not (is-eq (get status alert) STATUS_RESOLVED)) ERR_ALERT_ALREADY_PROCESSED)
        
        ;; Update alert with notification attempt
        (map-set alerts alert-id updated-alert)
        
        ;; Log notification attempts (simplified - would iterate through contacts in real implementation)
        (begin
            (map-set notification-log { alert-id: alert-id, contact-id: (default-to u1 (element-at contact-ids u0)), method: notification-method } {
                sent-at: stacks-block-height,
                delivered: true, ;; Simplified - assume delivery
                delivery-time: (some stacks-block-height),
                failure-reason: none,
                retry-count: u0,
                response-received: false,
                response-time: none,
                response-content: none,
                cost: none,
                provider: none
            })
        )
        
        (ok (len contact-ids))
    )
)

;; Acknowledge alert
(define-public (acknowledge-alert
    (alert-id uint)
    (acknowledgment-notes (optional (string-ascii 200)))
)
    (let 
        (
            (alert (unwrap! (map-get? alerts alert-id) ERR_NOT_FOUND))
            (response-time (- stacks-block-height (get created-at alert)))
        )
        (asserts! (var-get contract-enabled) (err u999))
        (asserts! (is-eq (get status alert) STATUS_PENDING) ERR_ALERT_ALREADY_PROCESSED)
        
        (map-set alerts alert-id
            (merge alert {
                status: STATUS_ACKNOWLEDGED,
                acknowledged-by: (some tx-sender),
                acknowledged-at: (some stacks-block-height),
                response-time: (some response-time)
            })
        )
        
        ;; Remove from active escalations if exists
        (map-delete active-escalations alert-id)
        
        (ok response-time)
    )
)

;; Resolve alert
(define-public (resolve-alert
    (alert-id uint)
    (resolution-notes (string-ascii 300))
    (was-false-alarm bool)
)
    (let 
        (
            (alert (unwrap! (map-get? alerts alert-id) ERR_NOT_FOUND))
        )
        (asserts! (var-get contract-enabled) (err u999))
        (asserts! (can-manage-alerts tx-sender) ERR_UNAUTHORIZED)
        (asserts! (not (is-eq (get status alert) STATUS_RESOLVED)) ERR_ALERT_ALREADY_PROCESSED)
        
        (map-set alerts alert-id
            (merge alert {
                status: STATUS_RESOLVED,
                resolved-by: (some tx-sender),
                resolved-at: (some stacks-block-height),
                resolution-notes: (some resolution-notes),
                false-alarm: was-false-alarm
            })
        )
        
        ;; Clean up active escalations
        (map-delete active-escalations alert-id)
        
        (ok true)
    )
)

;; Start alert escalation
(define-public (start-escalation
    (alert-id uint)
    (escalation-rule-id uint)
    (escalation-reason (string-ascii 200))
)
    (let 
        (
            (alert (unwrap! (map-get? alerts alert-id) ERR_NOT_FOUND))
            (escalation-rule (unwrap! (map-get? escalation-rules escalation-rule-id) ERR_NOT_FOUND))
        )
        (asserts! (var-get contract-enabled) (err u999))
        (asserts! (can-manage-alerts tx-sender) ERR_UNAUTHORIZED)
        (asserts! (not (is-some (map-get? active-escalations alert-id))) ERR_ESCALATION_ACTIVE)
        (asserts! (>= (get priority alert) (get priority-threshold escalation-rule)) ERR_INVALID_PARAMS)
        
        ;; Create active escalation record
        (map-set active-escalations alert-id {
            escalation-level: u1,
            next-escalation-time: (+ stacks-block-height (get time-delay escalation-rule)),
            contacts-notified: (list),
            authorities-notified: false,
            escalation-rule-id: escalation-rule-id,
            started-by: tx-sender,
            started-at: stacks-block-height,
            last-attempt: stacks-block-height,
            attempt-count: u0,
            success-count: u0,
            next-contacts: (get escalation-contacts escalation-rule),
            escalation-reason: escalation-reason
        })
        
        ;; Update alert status
        (map-set alerts alert-id
            (merge alert {
                status: STATUS_ESCALATED,
                escalation-count: (+ (get escalation-count alert) u1),
                last-escalation: (some stacks-block-height)
            })
        )
        
        (ok true)
    )
)

;; Update user alert preferences
(define-public (update-alert-preferences
    (notification-methods (list 5 uint))
    (quiet-hours-start uint)
    (quiet-hours-end uint)
    (priority-threshold uint)
    (emergency-bypass bool)
)
    (begin
        (asserts! (var-get contract-enabled) (err u999))
        (asserts! (and (< quiet-hours-start u24) (< quiet-hours-end u24)) ERR_INVALID_PARAMS)
        (asserts! (and (>= priority-threshold u1) (<= priority-threshold u5)) ERR_INVALID_PARAMS)
        
        (map-set user-preferences tx-sender {
            notification-methods: notification-methods,
            quiet-hours-start: quiet-hours-start,
            quiet-hours-end: quiet-hours-end,
            quiet-hours-enabled: true,
            priority-threshold: priority-threshold,
            alert-frequency-limit: u10, ;; Default 10 per hour
            custom-ringtone: none,
            vibration-enabled: true,
            location-based-alerts: true,
            alert-categories: (list ALERT_SECURITY_BREACH ALERT_FIRE ALERT_MEDICAL),
            backup-contacts: (list),
            emergency-bypass: emergency-bypass,
            vacation-mode: false,
            vacation-delegate: none
        })
        
        (ok true)
    )
)

;; Set notification template
(define-public (set-notification-template
    (alert-type uint)
    (priority uint)
    (sms-template (string-ascii 160))
    (email-subject (string-ascii 100))
    (email-body (string-ascii 1000))
)
    (begin
        (asserts! (var-get contract-enabled) (err u999))
        (asserts! (can-manage-alerts tx-sender) ERR_UNAUTHORIZED)
        (asserts! (valid-alert-type alert-type) ERR_INVALID_PARAMS)
        (asserts! (and (>= priority u1) (<= priority u5)) ERR_INVALID_PARAMS)
        
        (map-set notification-templates { alert-type: alert-type, priority: priority } {
            sms-template: sms-template,
            email-subject: email-subject,
            email-body: email-body,
            voice-message: "Security alert at your property. Please check immediately.",
            push-title: "Security Alert",
            push-body: sms-template,
            urgency-indicators: (if (>= priority PRIORITY_CRITICAL) "CRITICAL" "ALERT"),
            custom-sound: none,
            repeat-interval: (if (>= priority PRIORITY_HIGH) u5 u15),
            max-repeats: (if (>= priority PRIORITY_CRITICAL) u10 u3),
            template-active: true
        })
        
        (ok true)
    )
)

;; Read-Only Functions

;; Get alert information
(define-read-only (get-alert (alert-id uint))
    (map-get? alerts alert-id)
)

;; Get emergency contact
(define-read-only (get-emergency-contact (contact-id uint))
    (map-get? emergency-contacts contact-id)
)

;; Get escalation rule
(define-read-only (get-escalation-rule (escalation-id uint))
    (map-get? escalation-rules escalation-id)
)

;; Get active escalation
(define-read-only (get-active-escalation (alert-id uint))
    (map-get? active-escalations alert-id)
)

;; Get user preferences
(define-read-only (get-user-preferences (user principal))
    (map-get? user-preferences user)
)

;; Get notification template
(define-read-only (get-notification-template (alert-type uint) (priority uint))
    (map-get? notification-templates { alert-type: alert-type, priority: priority })
)

;; Get alert statistics
(define-read-only (get-alert-stats (day uint))
    (map-get? alert-statistics day)
)

;; Get notification log entry
(define-read-only (get-notification-log (alert-id uint) (contact-id uint) (method uint))
    (map-get? notification-log { alert-id: alert-id, contact-id: contact-id, method: method })
)

;; Get system status
(define-read-only (get-system-status)
    {
        total-alerts: (var-get total-alerts),
        total-contacts: (var-get total-contacts),
        contract-enabled: (var-get contract-enabled),
        global-mute: (var-get global-mute),
        next-alert-id: (var-get next-alert-id),
        next-contact-id: (var-get next-contact-id)
    }
)

;; Check if alert should escalate
(define-read-only (should-escalate (alert-id uint))
    (match (map-get? alerts alert-id)
        alert
            (match (map-get? active-escalations alert-id)
                escalation
                    (and 
                        (>= stacks-block-height (get next-escalation-time escalation))
                        (not (is-eq (get status alert) STATUS_ACKNOWLEDGED))
                    )
                false
            )
        false
    )
)

;; Get alerts by status
(define-read-only (get-alerts-by-status (status uint))
    ;; Simplified - would normally filter alerts
    (list u1 u2 u3) ;; Example alert IDs
)

;; Get high priority alerts count
(define-read-only (get-critical-alerts-count)
    ;; Simplified count - would normally count high/critical priority pending alerts
    u0
)
