const test=require("node:test");
const assert=require("node:assert/strict");
const {filterRows,progress,deadlineQueue}=require("./privacy_operations.js");
const a={id:"a",name:"Alpha",aliases:[{id:"old-a",name:"Old Alpha"}],website_hosts:["example.org"],priority:"critical",category:"people-search",review_origin:"bundled",discovery_lead:true,exposures:[{status:"suspected"}],requests:[{ref:"req-a",status:"sent",deadline:"overdue",due_at:20}]};
const b={...a,id:"b",name:"Beta",aliases:[],website_hosts:[],priority:"unknown",category:"unclassified",review_origin:"none",discovery_lead:false,exposures:[],requests:[]};
const c={...b,id:"c",name:"Gamma",requests:[{ref:"req-c",status:"done",deadline:"closed",due_at:0}]};
test("combined filters and alias search",()=>{
    assert.deepEqual(filterRows([b,a],{search:"OLD-A",priority:"critical",exposure:"suspected",deadline:"overdue"}).map(x=>x.id),["a"]);
    assert.equal(filterRows([a,b],{search:"example.org",queue:"reviewed"}).length,1);
    assert.equal(filterRows([a,b],{exposure:"unknown",request:"none"})[0].id,"b");
});
test("risk and deadline ordering",()=>{
    assert.equal(filterRows([b,a],{})[0].id,"a");
    assert.equal(filterRows([b,a],{sort:"deadline"})[0].id,"a");
});
test("progress excludes dismissed, not broker claims",()=>{
    assert.deepEqual(progress({verified_removed:2,reported_removed:1,dismissed:3,suspected:1}),{eligible:4,verified:2,percent:50});
    assert.equal(progress({dismissed:2}).percent,null);
});
test("queue excludes closed and retains blocked",()=>{
    const d={...b,id:"d",requests:[{ref:"req-d",status:"form",deadline:"needs_review",due_at:0}]};
    assert.deepEqual(deadlineQueue([c,d,a]).map(x=>x.ref),["req-a","req-d"]);
});
