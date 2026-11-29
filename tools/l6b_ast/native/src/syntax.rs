use crate::protocol::Budgets;
use ruff_python_ast::{Alias, Expr, Mod, Operator, PythonVersion, Stmt};
use ruff_python_parser::{parse_unchecked, Mode, ParseOptions};
use ruff_text_size::{Ranged, TextRange};
use serde::Serialize;

type Result<T> = std::result::Result<T, &'static str>;
const OUT: &str = "OUTSIDE_NATIVE_SCOPE";
const LIMIT: &str = "NATIVE_BUDGET";
/// Kind, parent index, syntactic range, identifier range, auxiliary integer.
/// All ranges refer to original bytes including a possible UTF-8 BOM.
#[derive(Serialize)]
pub struct Row(&'static str, u32, u32, u32, u32, u32, u32);
struct Builder<'a> {
    source: &'a str, bom: u32, rows: Vec<Row>, limit: &'a Budgets,
}
impl Builder<'_> {
    fn add(&mut self, kind:&'static str, p:u32, range:TextRange, name:Option<TextRange>, aux:u32) -> Result<u32> {
        if self.rows.len() >= self.limit.nodes.min(8192) { return Err(LIMIT); }
        let index=self.rows.len() as u32 + 1;
        let (a,z)=name.map_or((0,0),|r|(r.start().to_u32()+self.bom,r.end().to_u32()+self.bom));
        self.rows.push(Row(kind,p,range.start().to_u32()+self.bom,range.end().to_u32()+self.bom,a,z,aux));
        Ok(index)
    }
    fn spelling(&self, r:TextRange) -> &str { &self.source[usize::from(r.start())..usize::from(r.end())] }
    fn name(&self,r:TextRange) -> Result<()> {
        let text=self.spelling(r);
        if text.is_empty() || text.len()>120 || text=="__debug__" ||
            !text.bytes().all(|c| c.is_ascii_alphanumeric() || c==b'_') { Err(OUT) } else { Ok(()) }
    }
    fn expr(&mut self, e:&Expr,p:u32,depth:usize) -> Result<()> {
        if depth > self.limit.depth.min(24) { return Err(LIMIT); }
        let r=e.range();
        match e {
            Expr::Name(_) => {self.name(r)?; self.add("Name",p,r,Some(r),0)?;}
            Expr::NumberLiteral(_) if self.spelling(r).len()<=9 && self.spelling(r).bytes().all(|c| c.is_ascii_digit()) => {self.add("Int",p,r,None,0)?;}
            Expr::BinOp(n) if matches!(n.op, Operator::Add | Operator::Mult) => {
                let k=self.add("BinOp",p,r,None,u32::from(n.op==Operator::Mult))?;
                self.expr(&n.left,k,depth+1)?; self.expr(&n.right,k,depth+1)?;
            }
            Expr::Call(n) if matches!(*n.func,Expr::Name(_)) && n.arguments.args.len()<=2 && n.arguments.keywords.is_empty() => {
                let k=self.add("Call",p,r,None,0)?;
                self.expr(&n.func,k,depth+1)?;
                for arg in &n.arguments.args { self.expr(arg,k,depth+1)?; }
            }
            _ => return Err(OUT),
        }
        Ok(())
    }
    fn alias(&mut self, alias:&Alias,p:u32) -> Result<()> {
        self.name(alias.name.range())?;
        let k=self.add("alias",p,alias.range(),Some(alias.name.range()),0)?;
        if let Some(n)=&alias.asname { self.name(n.range())?; self.add("as",k,n.range(),Some(n.range()),0)?; }
        Ok(())
    }
    fn suite(&mut self, suite:&[Stmt], parent:u32, depth:usize, in_function:bool) -> Result<()> {
        if depth>self.limit.depth.min(16) { return Err(LIMIT); }
        for stmt in suite {
            let r=stmt.range();
            match stmt {
                Stmt::ClassDef(n) if n.decorator_list.is_empty() && n.arguments.is_none() && n.type_params.is_none() => {
                    self.name(n.name.range())?;
                    let k=self.add("ClassDef",parent,r,Some(n.name.range()),0)?;
                    self.suite(&n.body,k,depth+1,false)?;
                }
                Stmt::FunctionDef(n) if n.decorator_list.is_empty() && n.returns.is_none() && n.type_params.is_none() => {
                    let args=&n.parameters;
                    if !args.posonlyargs.is_empty() || !args.kwonlyargs.is_empty() || args.kwarg.is_some()
                         || args.vararg.is_some() || args.args.len()>1 { return Err(OUT); }
                    self.name(n.name.range())?;
                    let kind=if n.is_async {"AsyncFunctionDef"} else {"FunctionDef"};
                    let k=self.add(kind,parent,r,Some(n.name.range()),0)?;
                    for a in &args.args {
                        if a.default.is_some() || a.parameter.annotation.is_some() {return Err(OUT);}
                        self.name(a.parameter.name.range())?;
                        self.add("arg",k,a.parameter.range(),Some(a.parameter.name.range()),0)?;
                    }
                    self.suite(&n.body,k,depth+1,true)?;
                }
                Stmt::Return(n) if in_function => {
                    let k=self.add("Return",parent,r,None,0)?;
                    if let Some(e)=&n.value {self.expr(e,k,depth+1)?;}
                }
                Stmt::Pass(_) => {self.add("Pass",parent,r,None,0)?;}
                Stmt::Import(n) if n.names.len()==1 => {
                    let k=self.add("Import",parent,r,None,0)?;
                    self.alias(&n.names[0],k)?;
                }
                Stmt::ImportFrom(n) if n.names.len()==1 && n.module.is_some() && n.level<=8 => {
                    let name=n.module.as_ref().unwrap().range();
                    self.name(name)?;
                    if self.spelling(name)=="__future__" {return Err(OUT);}
                    let k=self.add("ImportFrom",parent,r,Some(name),n.level)?;
                    self.alias(&n.names[0],k)?;
                }
                _ => return Err(OUT),
            }
        }
        Ok(())
    }
}
pub fn extract(raw:&[u8], budgets:&Budgets) -> Result<Vec<Row>> {
    let payload=raw.strip_prefix(&[0xef,0xbb,0xbf]).unwrap_or(raw);
    // A small lexical envelope also bounds third-party parser recursion and numeric conversion.
    if payload.len()>32768 || !payload.iter().all(|c| c.is_ascii_alphanumeric() || b"_ .,:()+*\r\n".contains(c)) {return Err(OUT);}
    let source=std::str::from_utf8(payload).map_err(|_|OUT)?;
    let mut nesting=0i32;
    for line in source.split('\n') {
        let line=line.strip_suffix('\r').unwrap_or(line);
        if line.len()>768 || line.contains('\r') || line.len()-line.trim_start_matches(' ').len()>64 {return Err(OUT);}
        for c in line.bytes() {
            if c==b'(' {nesting+=1;} else if c==b')' {nesting-=1;}
            if !(0..=12).contains(&nesting) {return Err(OUT);}
        }
    }
    let options=ParseOptions::from(Mode::Module).with_target_version(PythonVersion::PY314);
    let parsed=parse_unchecked(source,options);
    if !parsed.has_no_syntax_errors() {return Err(OUT);}
    let Mod::Module(module)=parsed.syntax() else {return Err(OUT);};
    let mut b=Builder{source,bom:(raw.len()-payload.len()) as u32,rows:Vec::new(),limit:budgets};
    b.suite(&module.body,0,1,false)?;
    Ok(b.rows)
}

