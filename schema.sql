-- ADBOOST DZ : شغّل هذا الملف مرة واحدة في Supabase > SQL Editor
create table profiles(id uuid primary key references auth.users on delete cascade,
 name text not null default '' check(length(name)<=60), phone text default '' check(length(phone)<=20),
 role text not null default 'user' check(role in('user','admin')), banned boolean not null default false,
 created_at timestamptz default now());
create table plans(id bigint generated always as identity primary key, name text not null,
 price int not null check(price>=0), days int not null check(days>0), slots int not null check(slots>0),
 active boolean not null default true);
create table ads(id bigint generated always as identity primary key,
 user_id uuid not null default auth.uid() references profiles on delete cascade,
 title text not null check(length(title) between 3 and 100),
 description text not null check(length(description) between 10 and 3000),
 price bigint not null check(price>=0), category text not null, wilaya text not null,
 phone text not null check(phone ~ '^0[0-9]{8,9}$'),
 image_url text not null check(image_url like 'https://%'),
 status text not null default 'pending' check(status in('pending','approved','rejected')),
 featured_until timestamptz, views int not null default 0, created_at timestamptz default now());
create table favorites(user_id uuid default auth.uid() references profiles on delete cascade,
 ad_id bigint references ads on delete cascade, primary key(user_id,ad_id));
create table orders(id bigint generated always as identity primary key,
 user_id uuid not null default auth.uid() references profiles on delete cascade,
 plan_id bigint not null references plans, amount int, days int, slots int, used int default 0,
 reference text not null check(length(reference) between 4 and 80),
 status text default 'pending' check(status in('pending','paid','rejected')),
 expires_at timestamptz, created_at timestamptz default now());
create table messages(id bigint generated always as identity primary key,
 name text not null check(length(name) between 2 and 60), email text not null check(length(email)<=120),
 body text not null check(length(body) between 5 and 2000), created_at timestamptz default now());
create table visits(day date primary key, total int not null default 0);

create function is_admin() returns boolean language sql stable security definer set search_path=public as
$$select exists(select 1 from profiles where id=auth.uid() and role='admin' and not banned)$$;
create function is_banned(u uuid) returns boolean language sql stable security definer set search_path=public as
$$select coalesce((select banned from profiles where id=u),false)$$;

create function new_user() returns trigger language plpgsql security definer set search_path=public as $$begin
 insert into profiles(id,name) values(new.id,left(coalesce(new.raw_user_meta_data->>'name',''),60)); return new; end$$;
create trigger t_new_user after insert on auth.users for each row execute function new_user();

-- منع المستخدم من تغيير الحقول الحساسة
create function guard() returns trigger language plpgsql set search_path=public as $$begin
 if current_user in('anon','authenticated') and not is_admin() then
  if tg_table_name='profiles' then new.role:=old.role; new.banned:=old.banned;
  elsif tg_table_name='ads' then
   new.status:='pending';
   if tg_op='INSERT' then new.user_id:=auth.uid(); new.views:=0; new.featured_until:=null;
   else new.user_id:=old.user_id; new.views:=old.views; new.featured_until:=old.featured_until; end if;
  end if;
 end if; return new; end$$;
create trigger g1 before update on profiles for each row execute function guard();
create trigger g2 before insert or update on ads for each row execute function guard();

create function fill_order() returns trigger language plpgsql set search_path=public as $$begin
 select price,days,slots into new.amount,new.days,new.slots from plans where id=new.plan_id and active;
 if not found then raise exception 'الباقة غير متاحة'; end if;
 new.user_id:=auth.uid(); new.status:='pending'; new.used:=0; new.expires_at:=null; return new; end$$;
create trigger t_order before insert on orders for each row execute function fill_order();

create function review_order(oid bigint, ok boolean) returns void language plpgsql security definer set search_path=public as $$begin
 if not is_admin() then raise exception 'غير مسموح'; end if;
 update orders set status=case when ok then 'paid' else 'rejected' end,
  expires_at=case when ok then now()+make_interval(days=>days) end where id=oid and status='pending'; end$$;

create function feature_ad(aid bigint) returns void language plpgsql security definer set search_path=public as $$
declare o orders; begin
 perform 1 from ads where id=aid and user_id=auth.uid() and status='approved'
   and (featured_until is null or featured_until<now()) for update;
 if not found or is_banned(auth.uid()) then raise exception 'يجب أن يكون الإعلان لك، مقبولاً وغير مميز'; end if;
 select * into o from orders where user_id=auth.uid() and status='paid' and expires_at>now() and used<slots
   order by expires_at limit 1 for update;
 if not found then raise exception 'لا يوجد رصيد، اشترك في باقة أولاً'; end if;
 update orders set used=used+1 where id=o.id;
 update ads set featured_until=o.expires_at where id=aid; end$$;

create function view_ad(aid bigint) returns void language sql security definer set search_path=public as
$$update ads set views=views+1 where id=aid and status='approved'$$;
create function hit() returns void language sql security definer set search_path=public as
$$insert into visits values(current_date,1) on conflict(day) do update set total=visits.total+1$$;

alter table profiles enable row level security; alter table plans enable row level security;
alter table ads enable row level security; alter table favorites enable row level security;
alter table orders enable row level security; alter table messages enable row level security;
alter table visits enable row level security;
create policy p1 on profiles for select using(id=auth.uid() or is_admin());
create policy p2 on profiles for update using(id=auth.uid() or is_admin());
create policy l1 on plans for select using(active or is_admin());
create policy l2 on plans for all using(is_admin()) with check(is_admin());
create policy a1 on ads for select using((status='approved' and not is_banned(user_id)) or user_id=auth.uid() or is_admin());
create policy a2 on ads for insert with check(user_id=auth.uid() and not is_banned(auth.uid()));
create policy a3 on ads for update using((user_id=auth.uid() and not is_banned(auth.uid())) or is_admin());
create policy a4 on ads for delete using(user_id=auth.uid() or is_admin());
create policy f1 on favorites for all using(user_id=auth.uid()) with check(user_id=auth.uid());
create policy o1 on orders for select using(user_id=auth.uid() or is_admin());
create policy o2 on orders for insert with check(user_id=auth.uid() and not is_banned(auth.uid()));
create policy m1 on messages for insert with check(true);
create policy m2 on messages for select using(is_admin());
create policy m3 on messages for delete using(is_admin());
create policy v1 on visits for select using(is_admin());

insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
 values('ads','ads',true,2097152,array['image/jpeg','image/png','image/webp']);
create policy s1 on storage.objects for insert to authenticated
 with check(bucket_id='ads' and (storage.foldername(name))[1]=auth.uid()::text);
create policy s2 on storage.objects for select to authenticated
 using(bucket_id='ads' and ((storage.foldername(name))[1]=auth.uid()::text or public.is_admin()));
create policy s3 on storage.objects for delete to authenticated
 using(bucket_id='ads' and ((storage.foldername(name))[1]=auth.uid()::text or public.is_admin()));

-- أسعار مقترحة، عدّلها من لوحة الإدارة
insert into plans(name,price,days,slots) values('إعلان مميز',500,7,1),('باقة المحترف الشهرية',2000,30,5),('باقة الشركات الشهرية',5000,30,20);
