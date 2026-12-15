'use strict';
const screens=[...document.querySelectorAll('.radar-screen')];
const links=[...document.querySelectorAll('.radar-nav a')];
function select(){
 const id=location.hash.slice(1);
 const active=screens.some(s=>s.id===id)?id:'overview';
 for(const s of screens)s.hidden=s.id!==active;
 for(const a of links){if(a.hash==='#'+active)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current')}
 window.scrollTo(0,0);
}
window.addEventListener('hashchange',select);
select();
