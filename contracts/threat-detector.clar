;; Threat Detector Contract
;; Detect security threats through sensor data analysis

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_NOT_FOUND (err u101))
(define-constant ERR_INVALID_PARAMS (err u102))
(define-constant ERR_ALREADY_EXISTS (err u103))
(define-constant ERR_SENSOR_INACTIVE (err u104))
(define-constant ERR_INSUFFICIENT_PERMISSIONS (err u105))

;; Sensor types
(define-constant SENSOR_MOTION u1)
(define-constant SENSOR_DOOR_WINDOW u2)
(define-constant SENSOR_TEMPERATURE u3)
(define-constant SENSOR_SOUND u4)
(define-constant SENSOR_SMOKE u5)
(define-constant SENSOR_GAS u6)
(define-constant SENSOR_CAMERA u7)
(define-constant SENSOR_VIBRATION u8)

;; Threat levels
(define-constant THREAT_NONE u0)
(define-constant THREAT_LOW u1)
(define-constant THREAT_MEDIUM u2)
(define-constant THREAT_HIGH u3)
(define-constant THREAT_CRITICAL u4)

;; Sensor status
(define-constant STATUS_ACTIVE u1)
(define-constant STATUS_INACTIVE u2)
(define-constant STATUS_MAINTENANCE u3)
(define-constant STATUS_ERROR u4)

;; Data Variables
(define-data-var next-sensor-id uint u1)
(define-data-var next-event-id uint u1)
(define-data-var total-sensors uint u0)
(define-data-var total-threats uint u0)
(define-data-var system-armed bool false)
(define-data-var contract-enabled bool true)

;; Sensor registry
(define-map sensors
    uint ;; sensor-id
    {
        sensor-name: (string-ascii 50),
        sensor-type: uint,
        description: (string-ascii 200),
        location: (string-ascii 100),
        owner: principal,
        status: uint,
        last-reading: (optional uint),
        last-activity: uint,
        installation-date: uint,
        sensitivity: uint, ;; 1-10 scale
        battery-level: (optional uint), ;; 0-100 percentage
        firmware-version: (string-ascii 20),
        maintenance-due: (optional uint),
        false-alarm-count: uint,
        total-activations: uint
    }
)

;; Threat events
(define-map threat-events
    uint ;; event-id
    {
        sensor-id: uint,
        threat-level: uint,
        event-type: (string-ascii 50),
        description: (string-ascii 300),
        timestamp: uint,
        location: (string-ascii 100),
        sensor-reading: uint,
        confidence-score: uint, ;; 1-100
        verified: bool,
        false-alarm: bool,
        response-time: (optional uint),
        resolved: bool,
        resolution-time: (optional uint),
        resolution-method: (optional (string-ascii 100)),
        additional-data: (optional (string-ascii 500))
    }
)

;; Sensor thresholds and configurations
(define-map sensor-thresholds
    { sensor-type: uint, threat-level: uint }
    {
        min-threshold: uint,
        max-threshold: uint,
        time-window: uint, ;; seconds
        cooldown-period: uint, ;; seconds
        requires-confirmation: bool,
        auto-escalate: bool,
        escalation-delay: uint ;; seconds
    }
)

;; Security zones
(define-map security-zones
    uint ;; zone-id
    {
        zone-name: (string-ascii 50),
        description: (string-ascii 200),
        priority-level: uint, ;; 1-5
        sensors-list: (list 20 uint), ;; Sensor IDs in this zone
        armed: bool,
        bypass-enabled: bool,
        entry-delay: uint, ;; seconds
        exit-delay: uint, ;; seconds
        alarm-duration: uint, ;; seconds
        zone-type: (string-ascii 30) ;; "perimeter", "interior", "fire", "environmental"
    }
)

;; User permissions and access control
(define-map user-permissions
    principal
    {
        access-level: uint, ;; 1=read, 2=control, 3=admin
        allowed-sensors: (list 50 uint),
        allowed-zones: (list 10 uint),
        can-arm-system: bool,
        can-disarm-system: bool,
        can-acknowledge-alerts: bool,
        can-configure-sensors: bool,
        temporary-access: bool,
        access-expires: (optional uint),
        last-access: uint,
        access-granted-by: principal,
        access-granted-at: uint
    }
)

;; Threat pattern analysis
(define-map threat-patterns
    uint ;; pattern-id
    {
        pattern-name: (string-ascii 100),
        pattern-type: (string-ascii 50),
        sensor-sequence: (list 10 uint), ;; Expected sensor activation sequence
        time-constraints: (list 10 uint), ;; Time windows for each sensor
        confidence-threshold: uint,
        threat-escalation: uint,
        pattern-active: bool,
        detection-count: uint,
        false-positive-rate: uint,
        last-detected: (optional uint),
        created-by: principal,
        created-at: uint
    }
)

;; System analytics and statistics
(define-map system-analytics
    uint ;; day (timestamp / 86400)
    {
        total-events: uint,
        threat-events: uint,
        false-alarms: uint,
        sensor-failures: uint,
        average-response-time: uint,
        peak-activity-hour: uint,
        system-uptime: uint, ;; percentage
        battery-warnings: uint,
        maintenance-alerts: uint,
        user-interactions: uint
    }
)

;; Private Functions

;; Calculate threat score based on sensor reading and type
(define-private (calculate-threat-score (sensor-type uint) (reading uint) (sensitivity uint))
    (let 
        (
            (base-score (* reading sensitivity))
            (type-modifier (if (is-eq sensor-type SENSOR_SMOKE) u200
                          (if (is-eq sensor-type SENSOR_GAS) u200
                          (if (is-eq sensor-type SENSOR_MOTION) u100
                          (if (is-eq sensor-type SENSOR_DOOR_WINDOW) u150 u100)))))
        )
        (/ (* base-score type-modifier) u10000)
    )
)

;; Validate sensor type
(define-private (valid-sensor-type (sensor-type uint))
    (and (>= sensor-type u1) (<= sensor-type u8))
)

;; Validate threat level
(define-private (valid-threat-level (threat-level uint))
    (and (>= threat-level u0) (<= threat-level u4))
)

;; Check if user has permission for sensor
(define-private (user-can-access-sensor (user principal) (sensor-id uint))
    (match (map-get? user-permissions user)
        permissions 
            (or 
                (>= (get access-level permissions) u2)
                (is-some (index-of (get allowed-sensors permissions) sensor-id))
            )
        false
    )
)

;; Update system analytics
(define-private (update-analytics (event-type (string-ascii 20)))
    (let 
        (
            (today (/ stacks-block-height u144)) ;; Approximate day
            (current-analytics (default-to {
                total-events: u0,
                threat-events: u0,
                false-alarms: u0,
                sensor-failures: u0,
                average-response-time: u0,
                peak-activity-hour: u12,
                system-uptime: u100,
                battery-warnings: u0,
                maintenance-alerts: u0,
                user-interactions: u0
            } (map-get? system-analytics today)))
        )
        (map-set system-analytics today
            (merge current-analytics {
                total-events: (+ (get total-events current-analytics) u1),
                threat-events: (if (is-eq event-type "threat") 
                                 (+ (get threat-events current-analytics) u1)
                                 (get threat-events current-analytics))
            })
        )
    )
)

;; Public Functions

;; Register a new sensor
(define-public (register-sensor
    (sensor-name (string-ascii 50))
    (sensor-type uint)
    (description (string-ascii 200))
    (location (string-ascii 100))
    (sensitivity uint)
    (firmware-version (string-ascii 20))
)
    (let 
        (
            (sensor-id (var-get next-sensor-id))
        )
        (asserts! (var-get contract-enabled) (err u999))
        (asserts! (> (len sensor-name) u0) ERR_INVALID_PARAMS)
        (asserts! (valid-sensor-type sensor-type) ERR_INVALID_PARAMS)
        (asserts! (and (>= sensitivity u1) (<= sensitivity u10)) ERR_INVALID_PARAMS)
        
        (map-set sensors sensor-id {
            sensor-name: sensor-name,
            sensor-type: sensor-type,
            description: description,
            location: location,
            owner: tx-sender,
            status: STATUS_ACTIVE,
            last-reading: none,
            last-activity: stacks-block-height,
            installation-date: stacks-block-height,
            sensitivity: sensitivity,
            battery-level: (some u100),
            firmware-version: firmware-version,
            maintenance-due: none,
            false-alarm-count: u0,
            total-activations: u0
        })
        
        (var-set next-sensor-id (+ sensor-id u1))
        (var-set total-sensors (+ (var-get total-sensors) u1))
        (update-analytics "sensor-registration")
        
        (ok sensor-id)
    )
)

;; Process sensor reading and detect threats
(define-public (process-sensor-reading
    (sensor-id uint)
    (reading uint)
    (additional-data (optional (string-ascii 200)))
)
    (let 
        (
            (sensor (unwrap! (map-get? sensors sensor-id) ERR_NOT_FOUND))
            (threat-score (calculate-threat-score 
                          (get sensor-type sensor) 
                          reading 
                          (get sensitivity sensor)))
            (threat-level (if (< threat-score u25) THREAT_LOW
                         (if (< threat-score u50) THREAT_MEDIUM
                         (if (< threat-score u75) THREAT_HIGH THREAT_CRITICAL))))
        )
        (asserts! (var-get contract-enabled) (err u999))
        (asserts! (is-eq (get status sensor) STATUS_ACTIVE) ERR_SENSOR_INACTIVE)
        (asserts! (user-can-access-sensor tx-sender sensor-id) ERR_UNAUTHORIZED)
        
        ;; Update sensor with latest reading
        (map-set sensors sensor-id
            (merge sensor {
                last-reading: (some reading),
                last-activity: stacks-block-height,
                total-activations: (+ (get total-activations sensor) u1)
            })
        )
        
        ;; Create threat event if threat detected
        (if (> threat-level THREAT_NONE)
            (let 
                (
                    (event-id (var-get next-event-id))
                )
                (map-set threat-events event-id {
                    sensor-id: sensor-id,
                    threat-level: threat-level,
                    event-type: "sensor-activation",
                    description: (get description sensor),
                    timestamp: stacks-block-height,
                    location: (get location sensor),
                    sensor-reading: reading,
                    confidence-score: threat-score,
                    verified: false,
                    false-alarm: false,
                    response-time: none,
                    resolved: false,
                    resolution-time: none,
                    resolution-method: none,
                    additional-data: additional-data
                })
                
                (var-set next-event-id (+ event-id u1))
                (var-set total-threats (+ (var-get total-threats) u1))
                (update-analytics "threat")
                
                (ok { event-id: event-id, threat-level: threat-level, threat-score: threat-score })
            )
            (begin
                (update-analytics "normal")
                (ok { event-id: u0, threat-level: THREAT_NONE, threat-score: threat-score })
            )
        )
    )
)

;; Configure sensor thresholds
(define-public (configure-threshold
    (sensor-type uint)
    (threat-level uint)
    (min-threshold uint)
    (max-threshold uint)
    (time-window uint)
    (auto-escalate bool)
)
    (begin
        (asserts! (var-get contract-enabled) (err u999))
        (asserts! (valid-sensor-type sensor-type) ERR_INVALID_PARAMS)
        (asserts! (valid-threat-level threat-level) ERR_INVALID_PARAMS)
        (asserts! (< min-threshold max-threshold) ERR_INVALID_PARAMS)
        
        (map-set sensor-thresholds { sensor-type: sensor-type, threat-level: threat-level } {
            min-threshold: min-threshold,
            max-threshold: max-threshold,
            time-window: time-window,
            cooldown-period: u300, ;; 5 minutes default
            requires-confirmation: (>= threat-level THREAT_HIGH),
            auto-escalate: auto-escalate,
            escalation-delay: u600 ;; 10 minutes default
        })
        
        (ok true)
    )
)

;; Create security zone
(define-public (create-security-zone
    (zone-name (string-ascii 50))
    (description (string-ascii 200))
    (priority-level uint)
    (sensors-list (list 20 uint))
    (zone-type (string-ascii 30))
)
    (let 
        (
            (zone-id (var-get next-sensor-id)) ;; Reusing counter
        )
        (asserts! (var-get contract-enabled) (err u999))
        (asserts! (> (len zone-name) u0) ERR_INVALID_PARAMS)
        (asserts! (and (>= priority-level u1) (<= priority-level u5)) ERR_INVALID_PARAMS)
        
        (map-set security-zones zone-id {
            zone-name: zone-name,
            description: description,
            priority-level: priority-level,
            sensors-list: sensors-list,
            armed: false,
            bypass-enabled: false,
            entry-delay: u30, ;; 30 seconds default
            exit-delay: u60, ;; 60 seconds default
            alarm-duration: u300, ;; 5 minutes default
            zone-type: zone-type
        })
        
        (ok zone-id)
    )
)

;; Arm/disarm security system
(define-public (set-system-armed (armed bool))
    (begin
        (asserts! (var-get contract-enabled) (err u999))
        (match (map-get? user-permissions tx-sender)
            permissions
                (if armed
                    (asserts! (get can-arm-system permissions) ERR_UNAUTHORIZED)
                    (asserts! (get can-disarm-system permissions) ERR_UNAUTHORIZED)
                )
            (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        )
        
        (var-set system-armed armed)
        (update-analytics "system-control")
        
        (ok armed)
    )
)

;; Acknowledge threat event
(define-public (acknowledge-threat
    (event-id uint)
    (is-false-alarm bool)
    (resolution-method (string-ascii 100))
)
    (let 
        (
            (event (unwrap! (map-get? threat-events event-id) ERR_NOT_FOUND))
        )
        (asserts! (var-get contract-enabled) (err u999))
        (asserts! (not (get resolved event)) ERR_INVALID_PARAMS)
        
        (map-set threat-events event-id
            (merge event {
                verified: true,
                false-alarm: is-false-alarm,
                resolved: true,
                resolution-time: (some stacks-block-height),
                resolution-method: (some resolution-method)
            })
        )
        
        ;; Update sensor false alarm count if applicable
        (if is-false-alarm
            (let 
                (
                    (sensor (unwrap! (map-get? sensors (get sensor-id event)) ERR_NOT_FOUND))
                )
                (map-set sensors (get sensor-id event)
                    (merge sensor {
                        false-alarm-count: (+ (get false-alarm-count sensor) u1)
                    })
                )
            )
            true
        )
        
        (update-analytics "resolution")
        (ok true)
    )
)

;; Update sensor status
(define-public (update-sensor-status
    (sensor-id uint)
    (new-status uint)
    (battery-level (optional uint))
)
    (let 
        (
            (sensor (unwrap! (map-get? sensors sensor-id) ERR_NOT_FOUND))
        )
        (asserts! (var-get contract-enabled) (err u999))
        (asserts! (user-can-access-sensor tx-sender sensor-id) ERR_UNAUTHORIZED)
        (asserts! (and (>= new-status u1) (<= new-status u4)) ERR_INVALID_PARAMS)
        
        (map-set sensors sensor-id
            (merge sensor {
                status: new-status,
                battery-level: battery-level,
                last-activity: stacks-block-height
            })
        )
        
        (ok true)
    )
)

;; Grant user permissions
(define-public (grant-user-permissions
    (user principal)
    (access-level uint)
    (allowed-sensors (list 50 uint))
    (can-arm bool)
    (can-disarm bool)
)
    (begin
        (asserts! (var-get contract-enabled) (err u999))
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (asserts! (and (>= access-level u1) (<= access-level u3)) ERR_INVALID_PARAMS)
        
        (map-set user-permissions user {
            access-level: access-level,
            allowed-sensors: allowed-sensors,
            allowed-zones: (list),
            can-arm-system: can-arm,
            can-disarm-system: can-disarm,
            can-acknowledge-alerts: (>= access-level u2),
            can-configure-sensors: (>= access-level u3),
            temporary-access: false,
            access-expires: none,
            last-access: stacks-block-height,
            access-granted-by: tx-sender,
            access-granted-at: stacks-block-height
        })
        
        (ok true)
    )
)

;; Read-Only Functions

;; Get sensor information
(define-read-only (get-sensor (sensor-id uint))
    (map-get? sensors sensor-id)
)

;; Get threat event
(define-read-only (get-threat-event (event-id uint))
    (map-get? threat-events event-id)
)

;; Get sensor threshold
(define-read-only (get-threshold (sensor-type uint) (threat-level uint))
    (map-get? sensor-thresholds { sensor-type: sensor-type, threat-level: threat-level })
)

;; Get security zone
(define-read-only (get-security-zone (zone-id uint))
    (map-get? security-zones zone-id)
)

;; Get user permissions
(define-read-only (get-user-permissions (user principal))
    (map-get? user-permissions user)
)

;; Check if system is armed
(define-read-only (is-system-armed)
    (var-get system-armed)
)

;; Get system statistics
(define-read-only (get-system-stats)
    {
        total-sensors: (var-get total-sensors),
        total-threats: (var-get total-threats),
        system-armed: (var-get system-armed),
        contract-enabled: (var-get contract-enabled),
        next-sensor-id: (var-get next-sensor-id),
        next-event-id: (var-get next-event-id)
    }
)

;; Get daily analytics
(define-read-only (get-daily-analytics (day uint))
    (map-get? system-analytics day)
)

;; Get threat pattern
(define-read-only (get-threat-pattern (pattern-id uint))
    (map-get? threat-patterns pattern-id)
)

;; Check sensor health status
(define-read-only (get-sensor-health (sensor-id uint))
    (match (map-get? sensors sensor-id)
        sensor
            (let 
                (
                    (battery-ok (match (get battery-level sensor)
                                      some-level (> some-level u20)
                                      true))
                    (recently-active (< (- stacks-block-height (get last-activity sensor)) u1440)) ;; 24 hours
                    (low-false-alarms (< (get false-alarm-count sensor) u10))
                )
                (some {
                    sensor-id: sensor-id,
                    status: (get status sensor),
                    battery-ok: battery-ok,
                    recently-active: recently-active,
                    reliable: low-false-alarms,
                    health-score: (if (and battery-ok recently-active low-false-alarms) u100
                                  (if (and battery-ok recently-active) u75
                                  (if battery-ok u50 u25)))
                })
            )
        none
    )
)
