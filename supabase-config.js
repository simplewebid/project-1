const SUPABASE_URL = "https://lddnqvakrjwyzzikinkb.supabase.co";
const SUPABASE_KEY = "sb_publishable_CCE88thAW-zc80pRmj5YoA_T1NIZMfC";

const _supabase = window.supabase.createClient(SUPABASE_URL, SUPABASE_KEY);
window.DB = _supabase;