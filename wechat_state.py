"""Require both a lock notice and an unlock control, with no chat navigation."""
LOCKED_NAMES={'windows微信已被锁定','微信已被锁定','微信已锁定',
              'wechatforwindowsislocked','wechatislocked','weixinislocked'}
UNLOCK_NAMES={'解锁','在手机上解锁','在手机微信中解锁','解锁以继续使用',
              'unlock','unlock on phone','unlock to continue'}
def normalize(text):return ''.join((text or '').lower().split()).rstrip('。.!！')
def confirmed_locked(rows):
    if any(r.get('aid')=='MainView.main_tabbar' for r in rows):return False
    return (any(normalize(r.get('name')) in LOCKED_NAMES and r.get('type') in ('Text','Window','Pane') for r in rows)
            and any(r.get('name','').strip().lower() in UNLOCK_NAMES and r.get('type') in ('Button','Text','Hyperlink') for r in rows))
