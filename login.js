// 모닥불 로그인 페이지: 게임(주소가 켤 때마다 바뀐다)과 구글 사이를 잇는다. 아무것도 저장하거나 다른 곳으로 보내지 않는다.
// 게임 → 여기(#to 돌아갈 주소, n 한 번 쓰는 값, k 게임 서버의 공개 열쇠) → 구글 → 여기 → 게임(#google=잠근 증표). 서버 쪽은 server/app/google.mjs.
const CLIENT_ID = "915445104954-d8m8243l7b9vdkh9a21rm3h38nd1132g.apps.googleusercontent.com";

const encode = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const decode = text => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));

/** 돌아갈 수 있는 주소: 방장의 PC, 집 안 주소, cloudflared 빠른 터널만. */
function allowedOrigin(value) {
  let url;
  try { url = new URL(value); } catch { return null; }
  if (url.protocol === "https:" && /^[a-z0-9-]+\.trycloudflare\.com$/.test(url.hostname) && !url.port) return url.origin;
  const part = "(25[0-5]|2[0-4]\\d|1?\\d?\\d)";
  const home = new RegExp(`^(127\\.0\\.0\\.1|localhost|10\\.${part}\\.${part}\\.${part}|192\\.168\\.${part}\\.${part}|172\\.(1[6-9]|2\\d|3[01])\\.${part}\\.${part})$`);
  return url.protocol === "http:" && home.test(url.hostname) ? url.origin : null;
}

/** 구글에 보내는 nonce: 돌아갈 주소와 묶는다. 다른 주소가 받은 증표는 게임 서버에서 맞지 않는다. */
const boundNonce = async (n, to) => encode(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${n}|${to}`)));

/** 증표를 게임 서버의 공개 열쇠로 잠근다: 한 번 쓰는 공개 열쇠(65) + iv(12) + 글. */
async function seal(token, k) {
  const curve = { name: "ECDH", namedCurve: "P-256" };
  const theirs = await crypto.subtle.importKey("raw", decode(k), curve, false, []);
  const mine = await crypto.subtle.generateKey(curve, true, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey({ name: "ECDH", public: theirs }, mine.privateKey, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const [front, body] = [await crypto.subtle.exportKey("raw", mine.publicKey), await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(token))];
  return encode(new Uint8Array([...new Uint8Array(front), ...iv, ...new Uint8Array(body)]));
}

async function run() {
  const say = (text, to = null) => {
    document.getElementById("say").textContent = text;
    const back = document.getElementById("back");
    back.replaceChildren();
    if (!to) return;
    const link = document.createElement("a");
    link.href = to;
    link.textContent = "게임으로 돌아가기";
    back.append(link);
  };
  const params = new URLSearchParams(location.hash.slice(1));
  history.replaceState(null, "", location.pathname);
  if (params.get("to")) {
    if (!CLIENT_ID) return say("구글 로그인을 준비하는 중이에요. 조금 뒤에 다시 해 주세요.", allowedOrigin(params.get("to")));
    const to = allowedOrigin(params.get("to"));
    if (!to || !params.get("n") || !params.get("k")) return say("모닥불 게임에서 온 주소가 아니에요. 방장이 보낸 링크로 다시 들어가 주세요.");
    const state = encode(crypto.getRandomValues(new Uint8Array(18)));
    sessionStorage.setItem("login", JSON.stringify({ to, k: params.get("k"), state }));
    return location.replace(`https://accounts.google.com/o/oauth2/v2/auth?${new URLSearchParams({
      client_id: CLIENT_ID, redirect_uri: location.origin + location.pathname, response_type: "id_token", scope: "openid profile",
      nonce: await boundNonce(params.get("n"), to), state, prompt: "select_account"
    })}`);
  }
  if (!params.size) return say("모닥불 게임의 로그인 페이지예요. 방장이 보낸 링크로 들어가면 여기를 거쳐 가요.");
  const login = JSON.parse(sessionStorage.getItem("login") ?? "null");
  sessionStorage.removeItem("login");
  const to = login && allowedOrigin(login.to);
  if (!to || params.get("state") !== login.state) return say("로그인을 이어 가지 못했어요. 방장이 보낸 링크로 다시 들어가 주세요.", to);
  if (!params.get("id_token")) return location.replace(`${to}/#google=cancel`);
  say("게임으로 돌아가는 중이에요.", to);
  return location.replace(`${to}/#google=${await seal(params.get("id_token"), login.k)}`);
}
if (typeof document !== "undefined") run().catch(() => { document.getElementById("say").textContent = "로그인하지 못했어요. 방장이 보낸 링크로 다시 들어가 주세요."; });
