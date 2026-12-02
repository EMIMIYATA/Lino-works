
const encoder = new TextEncoder();

function json(data, status = 200, headers = {}) {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store",
      ...headers
    }
  });
}

function fail(message, status = 400) {
  throw Object.assign(new Error(message), { status });
}

function hex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map(x => x.toString(16).padStart(2, "0"))
    .join("");
}

async function hash(value) {
  return hex(await crypto.subtle.digest(
    "SHA-256", encoder.encode(value)
  ));
}

async function passwordHash(password, salt) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  return hex(await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt: encoder.encode(salt),
    iterations: 100000,
    hash: "SHA-256"
  }, key, 256));
}

function randomToken() {
  return hex(crypto.getRandomValues(
    new Uint8Array(32)
  ));
}

function required(value, max = 200) {
  if (
    typeof value !== "string" ||
    !value.trim() ||
    value.length > max
  ) fail("入力内容を確認してください");
  return value.trim();
}

function email(value) {
  const v = required(value).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) {
    fail("メールアドレスを確認してください");
  }
  return v;
}

async function company(req, env) {
  const token = req.headers.get("Cookie")
    ?.match(/(?:^|;\s*)lino_session=([a-f0-9]+)/)?.[1];

  if (!token) fail("ログインしてください", 401);

  const user = await env.DB.prepare(`
    SELECT c.id, c.name, c.email, c.verified
    FROM sessions s
    JOIN companies c ON c.id = s.company_id
    WHERE s.token_hash = ?
    AND s.expires_at > ?
  `).bind(await hash(token), Date.now()).first();

  if (!user) fail("ログインしてください", 401);
  return user;
}

async function admin(req, env) {
  const supplied = req.headers.get("Authorization");
  if (!env.ADMIN_TOKEN ||
      !supplied ||
      await hash(supplied) !==
      await hash("Bearer " + env.ADMIN_TOKEN)) {
    fail("管理者認証が必要です", 403);
  }
}

async function sendMail(env, to, subject, text) {
  if (!env.RESEND_API_KEY || !env.MAIL_FROM) {
    return false;
  }

  const result = await fetch(
    "https://api.resend.com/emails",
    {
      method: "POST",
      headers: {
        Authorization: "Bearer " + env.RESEND_API_KEY,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        from: env.MAIL_FROM,
        to: [to],
        subject,
        text
      })
    }
  );

  return result.ok;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;
    const db = env.DB;

    try {
      if (!path.startsWith("/api/")) {
        return env.ASSETS.fetch(req);
      }

      if (method !== "GET" &&
          req.headers.get("Origin") !== url.origin) {
        fail("不正なリクエストです", 403);
      }

      // 企業登録
      if (path === "/api/register" && method === "POST") {
        const b = await req.json();
        const address = email(b.email);
        const password = required(b.password, 128);

        if (password.length < 12) {
          fail("パスワードは12文字以上にしてください");
        }

        const existing = await db.prepare(
          "SELECT id FROM companies WHERE email = ?"
        ).bind(address).first();

        if (existing) fail("登録できませんでした", 409);

        const id = crypto.randomUUID();
        const salt = randomToken();

        await db.prepare(`
          INSERT INTO companies
          (id,name,representative,email,phone,address,
           password_hash,password_salt)
          VALUES (?,?,?,?,?,?,?,?)
        `).bind(
          id,
          required(b.name),
          required(b.representative),
          address,
          required(b.phone),
          required(b.address),
          await passwordHash(password, salt),
          salt
        ).run();

        const token = randomToken();

        await db.prepare(`
          INSERT INTO verification_tokens
          VALUES (?,?,?)
        `).bind(
          await hash(token),
          id,
          Date.now() + 86400000
        ).run();

        const sent = await sendMail(
          env,
          address,
          "Lino Work メールアドレス認証",
          "以下のURLから認証してください。\n" +
          url.origin + "/api/verify?token=" + token
        );

        return json({ ok: true, mailSent: sent });
      }

      // メール認証
      if (path === "/api/verify" && method === "GET") {
        const token = url.searchParams.get("token") || "";
        const tokenHash = await hash(token);

        const record = await db.prepare(`
          SELECT * FROM verification_tokens
          WHERE token_hash = ? AND expires_at > ?
        `).bind(tokenHash, Date.now()).first();

        if (!record) fail("認証URLが無効です");

        await db.batch([
          db.prepare(`
            UPDATE companies SET verified = 1 WHERE id = ?
          `).bind(record.company_id),
          db.prepare(`
            DELETE FROM verification_tokens WHERE token_hash = ?
          `).bind(tokenHash)
        ]);

        return Response.redirect(url.origin + "/", 303);
      }

      // ログイン
      if (path === "/api/login" && method === "POST") {
        const b = await req.json();

        const user = await db.prepare(`
          SELECT * FROM companies WHERE email = ?
        `).bind(email(b.email)).first();

        if (!user ||
            await passwordHash(
              required(b.password, 128),
              user.password_salt
            ) !== user.password_hash) {
          fail("メールまたはパスワードが違います", 401);
        }

        if (!user.verified) {
          fail("メール認証を完了してください", 403);
        }

        const token = randomToken();

        await db.prepare(`
          INSERT INTO sessions VALUES (?,?,?)
        `).bind(
          await hash(token),
          user.id,
          Date.now() + 86400000
        ).run();

        return json({ ok: true }, 200, {
          "Set-Cookie":
            "lino_session=" + token +
            "; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=86400"
        });
      }

      // ログアウト
      if (path === "/api/logout" && method === "POST") {
        const token = req.headers.get("Cookie")
          ?.match(/(?:^|;\s*)lino_session=([a-f0-9]+)/)?.[1];

        if (token) {
          await db.prepare(
            "DELETE FROM sessions WHERE token_hash = ?"
          ).bind(await hash(token)).run();
        }

        return json({ ok: true }, 200, {
          "Set-Cookie":
            "lino_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0"
        });
      }

      // 企業情報
      if (path === "/api/company" && method === "GET") {
        return json(await company(req, env));
      }

      // 求人申し込み
      if (path === "/api/jobs" && method === "POST") {
        const user = await company(req, env);
        const b = await req.json();

        if (b.consent !== true) {
          fail("掲載料金への同意が必要です");
        }

        const id = crypto.randomUUID();

        await db.prepare(`
          INSERT INTO jobs
          (id,company_id,title,description,salary,hours,
           employment_type,tags,amount)
          VALUES (?,?,?,?,?,?,?,?,16500)
        `).bind(
          id,
          user.id,
          required(b.title),
          required(b.description, 10000),
          required(b.salary),
          required(b.hours),
          required(b.employment_type),
          JSON.stringify(
            Array.isArray(b.tags)
              ? b.tags.slice(0, 20).map(t => required(t, 50))
              : []
          )
        ).run();

        const sent = await sendMail(
          env,
          user.email,
          "Lino Work 求人掲載のお申し込み",
          "掲載期間：2ヶ月間\n" +
          "初月無料・合計16,500円（税込）\n" +
          "一括前払いとなります。\n" +
          "入金確認と審査完了後に掲載を開始します。\n" +
          "お支払い方法は運営事務局よりご案内します。"
        );

        return json({ ok: true, id, mailSent: sent });
      }

      // 写真保存
      if (path === "/api/photos" && method === "POST") {
        const user = await company(req, env);
        const form = await req.formData();
        const jobId = String(form.get("jobId") || "");

        const job = await db.prepare(`
          SELECT id FROM jobs
          WHERE id = ? AND company_id = ?
          AND status = 'pending'
        `).bind(jobId, user.id).first();

        if (!job) fail("求人が見つかりません", 404);

        const files = form.getAll("photos");

        const count = await db.prepare(`
          SELECT COUNT(*) AS total
          FROM photos WHERE job_id = ?
        `).bind(jobId).first();

        if (!files.length || count.total + files.length > 5) {
          fail("写真は最大5枚です");
        }

        for (const file of files) {
          if (!(file instanceof File) ||
              !["image/jpeg","image/png","image/webp"]
                .includes(file.type) ||
              file.size > 5 * 1024 * 1024) {
            fail("写真はJPEG・PNG・WebP、1枚5MBまでです");
          }
        }

        for (let i = 0; i < files.length; i++) {
          const file = files[i];
          const id = crypto.randomUUID();
          const key = jobId + "/" + id;

          await env.PHOTOS.put(key, file.stream(), {
            httpMetadata: { contentType: file.type }
          });

          await db.prepare(`
            INSERT INTO photos VALUES (?,?,?,?)
          `).bind(
            id, jobId, key, count.total + i
          ).run();
        }

        return json({ ok: true });
      }

      // 公開求人一覧
      if (path === "/api/jobs" && method === "GET") {
        const { results } = await db.prepare(`
          SELECT j.id,j.title,j.description,j.salary,j.hours,
          j.employment_type,j.tags,j.ends_at,c.name AS company
          FROM jobs j
          JOIN companies c ON c.id = j.company_id
          WHERE j.status = 'published'
          AND j.payment_status = 'paid'
          AND j.ends_at > datetime('now')
          ORDER BY j.created_at DESC
          LIMIT 100
        `).all();

        for (const job of results) {
          const photos = await db.prepare(`
            SELECT id FROM photos WHERE job_id = ?
            ORDER BY position
          `).bind(job.id).all();

          job.photos = photos.results.map(
            p => "/api/photo/" + p.id
          );
        }

        return json(results);
      }

      // 公開写真
      if (path.startsWith("/api/photo/") && method === "GET") {
        const id = path.split("/").pop();

        const p = await db.prepare(`
          SELECT p.object_key FROM photos p
          JOIN jobs j ON j.id = p.job_id
          WHERE p.id = ?
          AND j.status = 'published'
          AND j.payment_status = 'paid'
          AND j.ends_at > datetime('now')
        `).bind(id).first();

        if (!p) fail("写真がありません", 404);

        const obj = await env.PHOTOS.get(p.object_key);
        if (!obj) fail("写真がありません", 404);

        return new Response(obj.body, {
          headers: {
            "Content-Type":
              obj.httpMetadata?.contentType || "image/jpeg",
            "X-Content-Type-Options": "nosniff"
          }
        });
      }

      // 企業の求人一覧
      if (path === "/api/my-jobs" && method === "GET") {
        const user = await company(req, env);

        const { results } = await db.prepare(`
          SELECT * FROM jobs
          WHERE company_id = ?
          ORDER BY created_at DESC
        `).bind(user.id).all();

        return json(results);
      }

      // 求人応募
      if (path === "/api/apply" && method === "POST") {
        const b = await req.json();

        const job = await db.prepare(`
          SELECT j.id,c.email FROM jobs j
          JOIN companies c ON c.id = j.company_id
          WHERE j.id = ?
          AND j.status = 'published'
          AND j.payment_status = 'paid'
          AND j.ends_at > datetime('now')
        `).bind(b.jobId).first();

        if (!job) fail("募集が終了しています", 404);
        if (b.consent !== true) fail("同意が必要です");

        await db.prepare(`
          INSERT INTO applications
          (id,job_id,name,email,message)
          VALUES (?,?,?,?,?)
        `).bind(
          crypto.randomUUID(),
          job.id,
          required(b.name),
          email(b.email),
          required(b.message, 5000)
        ).run();

        await sendMail(
          env,
          job.email,
          "Lino Work 新着応募のお知らせ",
          "求人に新しい応募がありました。\n" +
          "企業マイページをご確認ください。"
        );

        return json({ ok: true });
      }

      // 応募者管理
      if (path === "/api/applicants" && method === "GET") {
        const user = await company(req, env);

        const { results } = await db.prepare(`
          SELECT a.*,j.title
          FROM applications a
          JOIN jobs j ON j.id = a.job_id
          WHERE j.company_id = ?
          ORDER BY a.created_at DESC
        `).bind(user.id).all();

        return json(results);
      }

      if (path === "/api/applicants" && method === "POST") {
        const user = await company(req, env);
        const b = await req.json();

        if (!["new","interview","hired","rejected"]
            .includes(b.status)) fail("無効な状態です");

        await db.prepare(`
          UPDATE applications SET status = ?
          WHERE id = ? AND job_id IN (
            SELECT id FROM jobs WHERE company_id = ?
          )
        `).bind(b.status, b.id, user.id).run();

        return json({ ok: true });
      }

      // 管理者専用
      if (path.startsWith("/api/admin/")) {
        await admin(req, env);

        if (path === "/api/admin/jobs" && method === "GET") {
          const { results } = await db.prepare(`
            SELECT j.*,c.name AS company,c.email
            FROM jobs j
            JOIN companies c ON c.id = j.company_id
            ORDER BY j.created_at DESC
          `).all();

          return json(results);
        }

        // 銀行振込の入金確認
        if (path === "/api/admin/payment" && method === "POST") {
          const b = await req.json();

          await db.prepare(`
            UPDATE jobs SET payment_status = 'paid'
            WHERE id = ? AND status = 'pending'
            AND payment_status = 'unpaid'
          `).bind(b.id).run();

          return json({ ok: true });
        }

        // 求人審査・承認
        if (path === "/api/admin/approve" && method === "POST") {
          const b = await req.json();

          const result = await db.prepare(`
            UPDATE jobs SET
            status = 'published',
            starts_at = datetime('now'),
            ends_at = datetime('now','+2 months')
            WHERE id = ?
            AND payment_status = 'paid'
            AND status = 'pending'
          `).bind(b.id).run();

          if (!result.meta.changes) {
            fail("入金状況と審査状態を確認してください");
          }

          const job = await db.prepare(`
            SELECT c.email,j.title FROM jobs j
            JOIN companies c ON c.id = j.company_id
            WHERE j.id = ?
          `).bind(b.id).first();

          await sendMail(
            env,
            job.email,
            "Lino Work 求人掲載開始のお知らせ",
            job.title + "\n" +
            "審査が完了し、2ヶ月間の掲載を開始しました。"
          );

          return json({ ok: true });
        }

        if (path === "/api/admin/reject" && method === "POST") {
          const b = await req.json();

          await db.prepare(`
            UPDATE jobs SET status = 'rejected'
            WHERE id = ? AND status = 'pending'
          `).bind(b.id).run();

          return json({ ok: true });
        }
      }

      return json({ error: "ページがありません" }, 404);

    } catch (e) {
      return json({
        error: e.status ? e.message : "処理に失敗しました"
      }, e.status || 500);
    }
  },

  // 掲載期限の自動管理
  async scheduled(event, env, ctx) {
    ctx.waitUntil((async () => {
      await env.DB.prepare(`
        UPDATE jobs SET status = 'closed'
        WHERE status = 'published'
        AND ends_at <= datetime('now')
      `).run();

      await env.DB.prepare(`
        DELETE FROM sessions WHERE expires_at <= ?
      `).bind(Date.now()).run();
    })());
  }
};
