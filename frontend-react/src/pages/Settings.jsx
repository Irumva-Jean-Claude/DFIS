import { useState, useEffect } from 'react'
import { api, fmt } from '../api'
import { useToast } from '../context/ToastContext'
import KeyValue from '../components/KeyValue'
import { SkeletonPage } from '../components/Skeleton'

export default function Settings() {
  const toast = useToast()
  const [cfg, setCfg] = useState(null)
  const [rules, setRules] = useState(null)
  const [saving, setSaving] = useState(false)
  const [pol, setPol] = useState(null)
  const [testTo, setTestTo] = useState('')
  const [testing, setTesting] = useState(false)
  const [testRes, setTestRes] = useState(null)
  const [mailLog, setMailLog] = useState([])
  const loadLog = () => api('/settings/email/log').then(setMailLog).catch(() => {})
  useEffect(() => { loadLog() }, [])
  const [savingPol, setSavingPol] = useState(false)

  useEffect(() => {
    api('/settings').then(d => { setCfg(d); setRules(d.log_rules ? { ...d.log_rules } : null); setPol(d.policy) })
      .catch(err => toast(err.message, true))
  }, [])

  if (!cfg) return <SkeletonPage />

  const saveRules = async e => {
    e.preventDefault(); setSaving(true)
    try { const u = await api('/settings/log_rules', { method: 'PUT', body: rules }); setRules(u); toast('Rules saved') }
    catch (err) { toast(err.message, true) }
    finally { setSaving(false) }
  }

  const savePolicy = async e => {
    e.preventDefault(); setSavingPol(true)
    try { const u = await api('/settings/policy', { method: 'PUT', body: pol }); setPol(u); toast('Policy saved — applied immediately') }
    catch (err) { toast(err.message, true) }
    finally { setSavingPol(false) }
  }
  const sendTest = async e => {
    e.preventDefault(); setTesting(true); setTestRes(null)
    try { setTestRes(await api('/settings/email/test', { method: 'POST', body: { to: testTo } })); loadLog() }
    catch (err) { setTestRes({ ok: false, error: err.message }) }
    finally { setTesting(false) }
  }
  const P = (k, v) => setPol(p => ({ ...p, [k]: v }))
  const num = k => e => P(k, +e.target.value)
  const chk = k => e => P(k, e.target.checked)

  const setArr = (key, val) => setRules(r => ({ ...r, [key]: val.split('\n').map(s => s.trim()).filter(Boolean) }))

  return (
    <>
      <h1>System Settings</h1>

      <div className="card">
        <h2>System information</h2>
        <KeyValue data={{
          'Organization':       cfg.org_name,
          'Version':            cfg.version,
          'Database engine':    cfg.database,
          'Max upload size':    `${cfg.max_upload_mb} MB`,
          'Allowed extensions': cfg.allowed_extensions?.join(', '),
          'Retention period':   `${cfg.retention_days} days`,
          'Token lifetime':     `${cfg.access_token_minutes} minutes`,
          'Session idle timeout': `${cfg.session_idle_minutes} minutes`,
          'User approval required': cfg.require_user_approval ? 'Yes' : 'No',
        }} />
      </div>

      {pol && (
        <form onSubmit={savePolicy}>
          <div className="card">
            <h2>Organization &amp; branding</h2>
            <p className="muted" style={{ fontSize: 12 }}>Shown on the login screen and printed on every forensic report.</p>
            <label>Organization / laboratory name
              <input value={pol.org_name} maxLength={120} required onChange={e => P('org_name', e.target.value)} />
            </label>
            <label>Address &amp; contact (printed under the name on reports)
              <input value={pol.org_contact} maxLength={300} onChange={e => P('org_contact', e.target.value)} placeholder="e.g. Kigali, Rwanda · lab@example.org · +250 ..." />
            </label>
            <label>Report footer / confidentiality notice
              <input value={pol.report_footer} maxLength={300} onChange={e => P('report_footer', e.target.value)} placeholder="e.g. CONFIDENTIAL — for authorized use only" />
            </label>
            <label>Login-screen notice
              <input value={pol.login_banner} maxLength={400} onChange={e => P('login_banner', e.target.value)} />
            </label>
            <label>Time-zone label (shown for reference; stored times are always UTC)
              <input value={pol.timezone_label} maxLength={40} onChange={e => P('timezone_label', e.target.value)} />
            </label>
          </div>

          <div className="card">
            <h2>Security policy</h2>
            <h3>Passwords</h3>
            <label>Minimum length (8–64)
              <input type="number" min={8} max={64} value={pol.password_min_length} onChange={num('password_min_length')} />
            </label>
            <label className="check"><input type="checkbox" checked={pol.password_require_upper} onChange={chk('password_require_upper')} /> Require upper- and lower-case letters</label>
            <label className="check"><input type="checkbox" checked={pol.password_require_special} onChange={chk('password_require_special')} /> Require a special character (e.g. ! # $ %)</label>
            <p className="muted" style={{ fontSize: 12 }}>Letters and digits are always required. Applies to new passwords only.</p>

            <h3>Account lockout</h3>
            <div className="row">
              <label>Failed attempts before lock (3–20)
                <input type="number" min={3} max={20} value={pol.lock_threshold} onChange={num('lock_threshold')} />
              </label>
              <label>Lock duration (minutes)
                <input type="number" min={1} max={1440} value={pol.lock_minutes} onChange={num('lock_minutes')} />
              </label>
            </div>

            <h3>Sessions</h3>
            <div className="row">
              <label>Idle logout (minutes, 5–240)
                <input type="number" min={5} max={240} value={pol.session_idle_minutes} onChange={num('session_idle_minutes')} />
              </label>
              <label>Maximum session length (minutes, 5–1440)
                <input type="number" min={5} max={1440} value={pol.token_minutes} onChange={num('token_minutes')} />
              </label>
            </div>
            <p className="muted" style={{ fontSize: 12 }}>Session length applies to the next login. Idle logout applies the next time a page is loaded.</p>

            <h3>Accounts</h3>
            <label className="check"><input type="checkbox" checked={pol.require_user_approval} onChange={chk('require_user_approval')} /> New accounts must be approved by an administrator</label>
          </div>

          <div style={{ margin: '0 0 18px' }}>
            <button className="btn primary" disabled={savingPol}>{savingPol ? 'Saving…' : 'Save organization & security settings'}</button>
            <span className="muted" style={{ fontSize: 12, marginLeft: 12 }}>Every change is recorded in the audit trail.</span>
          </div>
        </form>
      )}

      <div className="card">
        <h2>Email notifications</h2>
        <div className={`note ${cfg.email_configured ? '' : 'warn'}`}
          style={{ borderColor: cfg.email_configured ? 'rgba(16,185,129,.3)' : 'rgba(245,158,11,.3)',
                   background: cfg.email_configured ? 'var(--green-bg)' : 'var(--amber-bg)',
                   color: cfg.email_configured ? 'var(--green)' : 'var(--amber)' }}>
          {cfg.email_configured
            ? `✓ Email configured — notifications will be sent from ${cfg.smtp_from}`
            : '⚠ Email not configured — set DFIS_SMTP_HOST, DFIS_SMTP_USER, DFIS_SMTP_PASS, DFIS_SMTP_FROM in your .env file to enable notifications.'}
        </div>
        {cfg.email_configured && (
          <KeyValue data={{
            'SMTP host': cfg.smtp_host,
            'SMTP port': cfg.smtp_port,
            'From address': cfg.smtp_from,
          }} />
        )}
        <h3>Send a test email</h3>
        <form onSubmit={sendTest} className="row" style={{ alignItems: 'flex-end' }}>
          <label style={{ flex: 1 }}>Recipient address
            <input type="email" required value={testTo} onChange={e => setTestTo(e.target.value)} placeholder="you@example.org" />
          </label>
          <button className="btn primary" disabled={testing || !cfg.email_configured} title={cfg.email_configured ? '' : 'Configure SMTP in .env first'}>
            {testing ? 'Sending…' : 'Send test'}
          </button>
        </form>
        {testRes && (
          <div className="note" style={{ marginTop: 10, color: testRes.ok ? 'var(--green)' : 'var(--red)',
               background: testRes.ok ? 'var(--green-bg)' : 'var(--red-bg)' }}>
            {testRes.ok ? '✓ Test email sent. Check the inbox (and spam folder).' : `✗ Sending failed: ${testRes.error}`}
          </div>
        )}

        {pol && (
          <form onSubmit={savePolicy}>
            <h3>Which events send an email</h3>
            <label className="check"><input type="checkbox" checked={pol.email_custody} onChange={chk('email_custody')} /> Custody transfer — notify the receiving person</label>
            <label className="check"><input type="checkbox" checked={pol.email_case_assigned} onChange={chk('email_case_assigned')} /> Case assignment — notify the investigator</label>
            <label className="check"><input type="checkbox" checked={pol.email_account_approved} onChange={chk('email_account_approved')} /> Account approved — notify the user</label>
            <label className="check"><input type="checkbox" checked={pol.email_password_reset} onChange={chk('email_password_reset')} /> Password reset — email the temporary password <span className="muted">(less secure; the admin already sees it on screen)</span></label>
            <button className="btn primary" disabled={savingPol} style={{ marginTop: 8 }}>{savingPol ? 'Saving…' : 'Save email options'}</button>
          </form>
        )}

        <h3>Recent emails</h3>
        {mailLog.length === 0
          ? <p className="muted" style={{ fontSize: 13 }}>No emails sent yet.</p>
          : (
            <div className="tablewrap"><table>
              <thead><tr><th>Time (UTC)</th><th>To</th><th>Event</th><th>Status</th></tr></thead>
              <tbody>{mailLog.map((m, i) => (
                <tr key={i}>
                  <td>{fmt(m.at)}</td><td>{m.to}</td><td>{m.event}</td>
                  <td title={m.error || ''} style={{ color: m.status === 'sent' ? 'var(--green)' : 'var(--red)' }}>
                    {m.status === 'sent' ? 'Sent' : `Failed${m.error ? ': ' + m.error.slice(0, 60) : ''}`}
                  </td>
                </tr>))}</tbody>
            </table></div>
          )}
      </div>

      {rules && (
        <div className="card">
          <h2>Log analysis rules</h2>
          <form onSubmit={saveRules}>
            <label>Authentication failure threshold (number of failures)
              <input type="number" value={rules.auth_failure_threshold ?? 5} min={2} max={1000}
                onChange={e => setRules(r => ({ ...r, auth_failure_threshold: +e.target.value }))} />
            </label>
            <label>Detection window (minutes)
              <input type="number" value={rules.window_minutes ?? 5} min={1} max={1440}
                onChange={e => setRules(r => ({ ...r, window_minutes: +e.target.value }))} />
            </label>
            <label>Privilege-escalation keywords (one per line)
              <textarea rows={5} value={(rules.privilege_keywords || []).join('\n')}
                onChange={e => setArr('privilege_keywords', e.target.value)} />
            </label>
            <label>Custom alert keywords (one per line)
              <textarea rows={5} value={(rules.custom_keywords || []).join('\n')}
                onChange={e => setArr('custom_keywords', e.target.value)} />
            </label>
            <button className="btn primary" disabled={saving}>{saving ? 'Saving…' : 'Save rules'}</button>
          </form>
        </div>
      )}
    </>
  )
}
