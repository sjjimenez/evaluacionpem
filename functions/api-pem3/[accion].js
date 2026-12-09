const acciones = new Set(['consultar','crearEquipo','unirEquipo','renovarInvitacion','confirmarEquipo','salirEquipo','descargar','entregar','comprobante']);
const maxBody=7500000;
function respuesta(obj,status=200){return new Response(JSON.stringify(obj),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store, private','X-Content-Type-Options':'nosniff'}});}
export async function onRequest({request,env,params}){
 if(request.method!=='POST')return respuesta({ok:false,error:'Método no permitido.'},405);
 const origen=request.headers.get('Origin');
 if(origen&&origen!==new URL(request.url).origin)return respuesta({ok:false,error:'Origen no autorizado.'},403);
 const accion=params.accion;
 if(!acciones.has(accion))return respuesta({ok:false,error:'Operación no permitida.'},404);
 const url=typeof env.PEM3_APPS_SCRIPT_URL==='string'?env.PEM3_APPS_SCRIPT_URL.trim():env.PEM3_APPS_SCRIPT_URL, secreto=env.PEM3_CLAVE_API;
 if(typeof url!=='string'||!/^https:\/\/script\.google\.com\/macros\/s\/[A-Za-z0-9_-]+\/exec$/.test(url)||typeof secreto!=='string'||secreto.length<32||secreto.length>200)return respuesta({ok:false,error:'Portal aún no configurado. Contacta al facilitador.'},503);
 if(!request.headers.get('Content-Type')?.toLowerCase().startsWith('application/json'))return respuesta({ok:false,error:'Formato no admitido.'},415);
 if(Number(request.headers.get('Content-Length')||0)>maxBody)return respuesta({ok:false,error:'Archivo demasiado grande.'},413);
 let datos;
 try{
  // Limitar también el cuerpo cuando no haya Content-Length.
  const reader=request.body.getReader(),decoder=new TextDecoder();let body='',n=0;
  while(true){const {value,done}=await reader.read();if(done)break;n+=value.byteLength;if(n>maxBody){await reader.cancel();return respuesta({ok:false,error:'Archivo demasiado grande.'},413);}body+=decoder.decode(value,{stream:true});}
  body+=decoder.decode();datos=JSON.parse(body);
  if(!datos||typeof datos!=='object'||Array.isArray(datos))throw Error();
 }catch{return respuesta({ok:false,error:'Solicitud inválida.'},400);}
 if(typeof datos.cedula!=='string'||!/^\d{5,12}$/.test(datos.cedula)||typeof datos.clave!=='string'||!/^[a-f0-9]{40}$/.test(datos.clave))return respuesta({ok:false,error:'Credenciales incorrectas.'},400);
 // No registrar credenciales, secretos ni URL de retorno de Google.
 let r;
 try {
  r=await fetch(url,{method:'POST',headers:{'Content-Type':'text/plain;charset=UTF-8'},body:JSON.stringify({accion,secreto,datos}),redirect:'manual'});
 } catch {
  return respuesta({ok:false,error:'PEM3-C01: no se pudo contactar Apps Script. Revisa la implementación.'},502);
 }
 // ContentService redirige el resultado a Google. Nunca reenviar el cuerpo ni el secreto.
 for(let i=0;[301,302,303,307,308].includes(r.status);i++){
  if(i>=4)return respuesta({ok:false,error:'PEM3-C02: demasiadas redirecciones de Google.'},502);
  let target;
  try { const location=r.headers.get('Location'); if(!location)throw Error(); target=new URL(location,r.url||url); } catch {return respuesta({ok:false,error:'PEM3-C02: redirección inválida de Google.'},502);}
  if(target.protocol!=='https:'||target.hostname!=='script.googleusercontent.com'||target.username||target.password||target.port)return respuesta({ok:false,error:'PEM3-C03: Google no permitió el acceso anónimo. Revisa los permisos de Apps Script.'},502);
  if(r.status===307||r.status===308)return respuesta({ok:false,error:'PEM3-C02: Google solicitó una redirección que conservaría el método. Revisa la implementación.'},502);
  try {r=await fetch(target.href,{method:'GET',redirect:'manual'});}catch{return respuesta({ok:false,error:'PEM3-C04: no se pudo obtener el resultado de Google.'},502);}
 }
 if(!r.ok)return respuesta({ok:false,error:`PEM3-C05: Google devolvió HTTP ${r.status}. Revisa la URL /exec, los permisos y la implementación.`},502);
 let result;
 try{result=await r.json();}catch{return respuesta({ok:false,error:'PEM3-C06: Apps Script no devolvió JSON. Revisa ApiCloudflare.gs, doPost y la versión implementada.'},502);}
 if(!result||typeof result.ok!=='boolean')return respuesta({ok:false,error:'PEM3-C07: respuesta incompatible. Revisa que la implementación sea de PEM 3.'},502);
 return respuesta(result,result.ok?200:400);
}
