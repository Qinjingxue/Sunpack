#include "tag_collection.hpp"
#include <ui/event.h>
#include <algorithm>
#include <cmath>

namespace spg {
namespace { constexpr float font=13, chipHeight=26, gap=4, closeWidth=22, textInset=8, closeGap=3; }
const std::wstring& TagCollection::label(const Tag& tag,std::wstring& scratch) const {
    if(tag.value.find_first_of(L"\r\n")==std::wstring::npos) return tag.value;
    scratch=tag.value;
    for(auto& c:scratch) { if(c==L'\r') c=L'␍'; else if(c==L'\n') c=L'↵'; }
    return scratch;
}
void TagCollection::SetItems(const std::string& source,const Json* draft) {
    if(!draft && source_==source) return;
    const auto original=draft?Json():parse_json(source);
    const auto& values=draft?*draft:original;
    std::vector<Tag> next; next.reserve(values.size());
    for(const auto& value:values) {
        if(value.is_string()) next.push_back({wide(value.get_ref<const std::string&>()), false});
        else next.push_back({wide(value.at("value").get_ref<const std::string&>()),value.at("regex").get<bool>()});
    }
    tags_=std::move(next); width_=-1;
    if(draft) source_.clear();
    else if(source_.capacity()/4>source.size()) source_=std::string(source);
    else source_=source;
    SetHighlights({},-1);
    hovered_=pressed_=-1;
    ui::RequestLayout();
}
void TagCollection::DoLayout() {
    const float width=std::max(1.0f,rect.right-rect.left);
    if(width_!=width) {
        float x=0,y=0;
        std::wstring scratch;
        for(auto& tag:tags_) {
            if(tag.width<0) {
                const auto& text=label(tag,scratch);
                tag.width=(ui::g_activeMeasureContext?ui::g_activeMeasureContext->MeasureTextWidth(text,font):float(text.size())*7)+textInset+closeGap+closeWidth;
            }
            float w=std::min(width,std::min(240.0f,std::max(38.0f,tag.width)));
            if(x>0 && x+w>width) { x=0; y+=chipHeight+gap; }
            tag.bounds={x,y,x+w,y+chipHeight}; x+=w+gap;
        }
        height_=tags_.empty()?chipHeight:y+chipHeight; width_=width;
        tick_height_=-1;
    }
    rect.bottom=rect.top+height_;
}
D2D1_RECT_F TagCollection::bounds(size_t index) const {
    auto r=tags_[index].bounds;
    r.left+=rect.left; r.right+=rect.left; r.top+=rect.top; r.bottom+=rect.top;
    return r;
}
int TagCollection::tag_at(float x,float y) const {
    auto it=std::lower_bound(tags_.begin(),tags_.end(),y-rect.top,[](const Tag& tag,float y){return tag.bounds.bottom<y;});
    for(;it!=tags_.end() && it->bounds.top<=y-rect.top;++it) {
        auto r=bounds(size_t(it-tags_.begin()));
        if(x>=r.left && x<=r.right) return int(it-tags_.begin());
    }
    return -1;
}
void TagCollection::OnDraw(ui::Renderer& r) {
    if(tags_.empty()) return;
    // Intersect scroll ancestors before searching the first visible row.
    float top=rect.top,bottom=rect.bottom;
    for(auto* p=Parent();p;p=p->Parent()) if(dynamic_cast<ui::ScrollViewWidget*>(p)) { top=std::max(top,p->rect.top); bottom=std::min(bottom,p->rect.bottom); }
    if(top>=bottom) return;
    auto first=std::lower_bound(tags_.begin(),tags_.end(),top-rect.top-chipHeight,[](const Tag& tag,float y){return tag.bounds.bottom<y;});
    auto match=std::lower_bound(highlights_.begin(),highlights_.end(),size_t(first-tags_.begin()),
        [](const Highlight& highlight,size_t tag){return highlight.tag<tag;});
    std::wstring scratch;
    for(auto it=first;it!=tags_.end() && it->bounds.top<=bottom-rect.top+chipHeight;++it) {
        auto index=size_t(it-tags_.begin()); auto box=bounds(index);
        while(match!=highlights_.end() && match->tag<index) ++match;
        if(r.IsCulled(box)) continue;
        auto bg=theme::IsDark()?theme::Rgba(255,255,255,0.08f):theme::Rgba(0,0,0,0.055f);
        auto fg=theme::kBtnText();
        if(it->regex) {
            bg=theme::IsDark()?theme::Rgba(65,160,220,0.22f):theme::Rgba(0,103,192,0.11f);
            fg=theme::IsDark()?theme::Rgba(140,219,255,1):theme::Rgba(0,82,145,1);
        }
        r.FillRoundedRect(box,4,4,bg);
        if(int(index)==hovered_ && hovered_close_) r.FillRoundedRect({box.right-closeWidth,box.top,box.right,box.bottom},4,4,theme::IsDark()?theme::Rgba(255,255,255,0.12f):theme::Rgba(0,0,0,0.08f));
        auto* previous=r.textHighlights;
        r.textHighlights=match!=highlights_.end() && match->tag==index?&match->ranges:nullptr;
        r.DrawText(label(*it,scratch),{box.left+textInset,box.top,box.right-closeWidth-closeGap,box.bottom},fg,font);
        r.textHighlights=previous;
        float cx=box.right-closeWidth/2,cy=(box.top+box.bottom)/2;
        r.DrawLine(cx-3,cy-3,cx+3,cy+3,fg,1); r.DrawLine(cx+3,cy-3,cx-3,cy+3,fg,1);
    }
}
void TagCollection::SetHighlights(std::vector<Highlight> highlights,int active_tag) {
    highlights_=std::move(highlights);
    active_tag_=active_tag>=0 && size_t(active_tag)<tags_.size()?active_tag:-1;
    tick_height_=-1;
    if(highlights_.empty()) decltype(ticks_)().swap(ticks_);
}
void TagCollection::SetActiveHighlight(size_t tag,size_t range,bool active) {
    auto found=std::lower_bound(highlights_.begin(),highlights_.end(),tag,
        [](const Highlight& highlight,size_t index){return highlight.tag<index;});
    if(found==highlights_.end() || found->tag!=tag || range>=found->ranges.size()) return;
    found->ranges[range].active=active;
    active_tag_=active?int(tag):-1;
}
void TagCollection::DrawSearchMarkers(ui::Renderer& r,const ui::ScrollViewWidget& scroll) const {
    if(highlights_.empty()) return;
    const auto box=scroll.ScrollbarTrackRect();
    const float height=box.bottom-box.top;
    if(tick_height_!=height) {
        tick_height_=height; ticks_.clear();
        for(const auto& item:highlights_) if(item.tag<tags_.size()) {
            const float y=tags_[item.tag].bounds.top+chipHeight/2;
            float at=std::floor(y/std::max(1.0f,height_)*(height-2));
            if(ticks_.empty() || ticks_.back()!=at) ticks_.push_back(at);
        }
    }
    for(float at:ticks_) r.FillRoundedRect({box.left,box.top+at,box.right,box.top+at+2},1,1,D2D1::ColorF(0xd2ad22));
    if(active_tag_>=0) {
        float at=box.top+(tags_[active_tag_].bounds.top+chipHeight/2)/std::max(1.0f,height_)*(box.bottom-box.top-3);
        r.FillRoundedRect({box.left,at,box.right,at+3},1,1,D2D1::ColorF(0xef8c22));
    }
}
bool TagCollection::OnMouseMove(const ui::MouseEvent& e) {
    hovered_=tag_at(e.x,e.y); cursor=hovered_>=0?ui::CursorKind::Pointer:ui::CursorKind::Default;
    hovered_close_=hovered_>=0 && e.x>=bounds(size_t(hovered_)).right-closeWidth;
    return Contains(e.x,e.y);
}
bool TagCollection::OnMouseDown(const ui::MouseEvent& e) { pressed_=tag_at(e.x,e.y); pressed_close_=pressed_>=0 && e.x>=bounds(size_t(pressed_)).right-closeWidth; return pressed_>=0; }
bool TagCollection::OnMouseUp(const ui::MouseEvent& e) {
    int pressed=pressed_; pressed_=-1;
    if(pressed<0 || pressed!=tag_at(e.x,e.y) || pressed_close_!=(e.x>=bounds(size_t(pressed)).right-closeWidth)) return false;
    auto action=onAction;
    if(!action) return false;
    auto value=tags_[pressed].value; bool regex=tags_[pressed].regex;
    action(pressed_close_,size_t(pressed),value,regex); return true;
}
}
