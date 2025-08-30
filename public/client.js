document.addEventListener('click',(e)=>{
  const fav = e.target.closest('[data-fav]'); if(!fav) return;
  const id = fav.getAttribute('data-fav'); const favs = new Set(JSON.parse(localStorage.getItem('favs')||'[]'));
  if(favs.has(id)){ favs.delete(id); fav.textContent='☆ Favori'; } else { favs.add(id); fav.textContent='★ Favori'; }
  localStorage.setItem('favs', JSON.stringify([...favs]));
});
