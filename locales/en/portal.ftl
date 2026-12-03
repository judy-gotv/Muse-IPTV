# portal — en (开发文档 §12.3, key 用点分层级)
portal-title = IPTV Player
portal-quota-used = { $used } of { $max } streams in use
portal-quota-remaining = { $count } streams remaining
portal-quota-exhausted = Concurrent stream limit reached. Stop another device and try again.
portal-quota-exhausted-title = Stream limit reached
portal-token-expired = Token expired
portal-no-channels = No channels available
portal-watch-now = Watch now
portal-plan-expires = Plan valid until { $date }
portal-device-online-since = Online since { $since }
portal-session-expires-in =
    { $days ->
        [0] Expires today
       *[other] Expires in { $days } days
    }
portal-devices = Devices
portal-faq = FAQ
portal-theme = Appearance
portal-watch = Watch
portal-display-name = Display name
portal-token-label = Token
portal-ticket-hint = Got a login link like /t/…? Just open it — the ticket is single-use and valid for 60 seconds.
portal-remember-device = Remember this device (90 days)
portal-quota-title = Concurrent quota
portal-player-retry = Retry
portal-player-retrying = Reconnecting… attempt { $n }, retry in { $secs }s
portal-player-hls-auto = Auto
portal-points-balance = Points balance: { $points } points
portal-allowed-groups = Allowed groups
portal-subscription-title = Subscription URL
portal-subscription-hint = Paste this URL into your player to get your channel list.
portal-copy = Copy
portal-copied = Copied
portal-never-expires = Never expires
portal-no-groups-set = No allowed groups set
portal-bound-devices = { $bound } / { $max } bound devices
portal-register = Register
portal-register-closed = Registration is closed
portal-register-hint = Registering creates your account and a Token — you'll be signed straight in, no admin step needed.
portal-logout-all = Sign out of all devices
portal-landing-hint = Paste your Token to sign in, or open the ticket link / scan the QR code from your admin.
portal-help-title = Help & support
portal-help-contact = For account issues, contact your admin or operator.
portal-faq-login = How do I sign in?
portal-faq-login-a = Open the ticket link from your admin, or paste your Token on the home page.
portal-faq-ticket = My login link does not work
portal-faq-ticket-a = Tickets are single-use and valid for 60 seconds. Ask your admin for a new login link.
portal-faq-limit = Why does playback say the stream limit is reached?
portal-faq-limit-a = Your Token allows only a limited number of concurrent streams. Go to Devices and sign out another device, then try again.
portal-faq-quality = Can I change quality?
portal-faq-quality-a = Yes — use the quality buttons on the watch page. The maximum quality is set by your plan.
portal-no-devices = No online devices
portal-no-epg = No program now
portal-no-history = No playback history yet
portal-no-plan = No plan
