// StudyLink: create an account from an approved email, its one-time join code
// and a chosen password. The code was handed over in person, so it proves the
// person is who the school approved; no confirmation email is needed.
import { createClient } from 'npm:@supabase/supabase-js@2'

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
}
const PASS_MIN = 12   // same as PASS_MIN in index.html
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...CORS, 'Content-Type': 'application/json' } })
const norm = (c: string) => String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '')

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: CORS })
  if (req.method !== 'POST') return json({ error: 'POST only' }, 405)
  let body: any
  try { body = await req.json() } catch { return json({ error: 'Bad request' }, 400) }
  const email = String(body.email || '').trim().toLowerCase()
  const code = norm(body.code)
  const password = String(body.password || '')
  if (!email.includes('@')) return json({ error: 'That is not an email address' }, 400)
  if (code.length < 6) return json({ error: 'Enter the join code you were given' }, 400)
  if (password.length < PASS_MIN) return json({ error: `Passwords must be at least ${PASS_MIN} characters` }, 400)

  const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!)
  const { data: row } = await admin.from('sl_staff').select('*').eq('email', email).maybeSingle()
  // One message for every wrong case, so nothing leaks about who is approved.
  const wrong = json({ error: 'That email and join code do not match, or the code has already been used' }, 400)
  if (!row || !row.join_code) return wrong
  if (norm(row.join_code) !== code) { await new Promise(r => setTimeout(r, 800)); return wrong }
  if (row.code_used_at) return json({ error: 'That code has already been used. Sign in, or use Forgotten password.' }, 400)

  // A member with a fresh code from the Members page is choosing a new password.
  // Only for sign-ins this function made: the project is shared with another app.
  if (row.user_id) {
    if (body.reset !== true) return json({ error: 'You already have an account. To choose a new password, tap Forgotten password, then I have a code.' }, 400)
    const { data: found } = await admin.auth.admin.getUserById(row.user_id)
    const u = found?.user, made = new Date(row.code_created_at || 0).getTime()
    if (!u || u.app_metadata?.via !== 'studylink-join' || String(u.email).toLowerCase() !== email) return json({ error: 'That account needs the emailed reset link instead' }, 400)
    if (made <= new Date(u.created_at).getTime() || Date.now() - made > 7 * 86400000) return json({ error: 'That code has expired. Ask for a new one.' }, 400)
    // Claim the code first, so it can't be used twice at once.
    const { data: claimed } = await admin.from('sl_staff').update({ code_used_at: new Date().toISOString() }).eq('email', email).eq('join_code', row.join_code).is('code_used_at', null).select('email')
    if (!claimed?.length) return wrong
    const { error } = await admin.auth.admin.updateUserById(u.id, { password })
    if (error) {
      await admin.from('sl_staff').update({ code_used_at: null }).eq('email', email)
      return json({ error: error.message }, 400)
    }
    return json({ ok: true, id: u.id })
  }

  // Open a two-minute window in which the auth guard lets this email in.
  await admin.from('sl_staff').update({ join_ticket: new Date().toISOString() }).eq('email', email)
  const { data: created, error } = await admin.auth.admin.createUser({
    email, password, email_confirm: true,
    user_metadata: { real_name: row.real_name, grade_level: row.grade_level },
    app_metadata: { via: 'studylink-join' },
  })
  if (error) {
    await admin.from('sl_staff').update({ join_ticket: null }).eq('email', email)
    if (/already|registered|exists/i.test(error.message)) return json({ error: 'An account already exists for that email. Sign in, or use Forgotten password.' }, 400)
    return json({ error: error.message }, 400)
  }
  await admin.from('sl_staff').update({ join_ticket: null, code_used_at: new Date().toISOString() }).eq('email', email)
  return json({ ok: true, id: created.user?.id })
})
