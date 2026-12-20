export async function handler(request, context) {
  return {
    statusCode: 200,
    headers: {
      'Content-Type': ['application/json']
    },
    body: JSON.stringify({ ok: true })
  };
}
