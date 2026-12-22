use objc2::rc::Retained;
use objc2::{ClassType, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
use objc2_core_foundation::{CGPoint, CGRect, CGSize};
use objc2_foundation::{NSObject, NSObjectProtocol, NSString, NSTimer};
use objc2_ui_kit::{
    UIApplication, UIApplicationDelegate, UIColor, UIRectFill, UIScreen, UIView, UIViewController,
    UIWindow,
};
use std::cell::{Cell, OnceCell};

thread_local! {
    static WINDOW:OnceCell<Retained<UIWindow>>=const{OnceCell::new()};
    static SEQ:Cell<u16>=const{Cell::new(0)};
}

define_class!(
    // SAFETY: UIKit owns the view, draws it on its main thread, and passes
    // a CGRect to drawRect:. No custom ivar lifetime is required.
    #[unsafe(super(UIView))]
    #[thread_kind=MainThreadOnly]
    struct PatternView;
    impl PatternView{
        #[unsafe(method(drawRect:))]
        fn draw(&self,_dirty:CGRect){
            let bounds=self.bounds();
            let n=SEQ.with(|s|s.replace(s.get().wrapping_add(1)));
            let stamp=(tapirun_pattern::clock_us()/1000) as u32;
            tapirun_pattern::draw(bounds.size.width as i32,bounds.size.height as i32,n,stamp,|[x,y,w,h],[r,g,b]|{
                UIColor::colorWithRed_green_blue_alpha(f64::from(r)/255.,f64::from(g)/255.,f64::from(b)/255.,1.).setFill();
                UIRectFill(CGRect::new(CGPoint::new(x.into(),y.into()),CGSize::new(w.into(),h.into())));
            });
        }
        #[unsafe(method(advance:))]
        fn tick(&self,_timer:&NSTimer){self.setNeedsDisplay();}
    }
);

define_class!(
    // SAFETY: the application delegate is a plain main-thread NSObject.
    #[unsafe(super(NSObject))]
    #[thread_kind=MainThreadOnly]
    struct Delegate;
    unsafe impl NSObjectProtocol for Delegate {}
    unsafe impl UIApplicationDelegate for Delegate {
        #[unsafe(method(applicationDidFinishLaunching:))]
        fn launch(&self, _app: &UIApplication) {
            let main = self.mtm();
            #[allow(deprecated)]
            let bounds = UIScreen::mainScreen(main).bounds();
            // This compatibility fixture also runs before the scene API.
            #[allow(deprecated)]
            let window = UIWindow::initWithFrame(UIWindow::alloc(main), bounds);
            let root = UIViewController::new(main);
            // SAFETY: PatternView has no ivars and inherits UIView's initializer.
            let view: Retained<PatternView> =
                unsafe { msg_send![PatternView::alloc(main),initWithFrame:bounds] };
            root.setView(Some(&view));
            window.setRootViewController(Some(&root));
            window.makeKeyAndVisible();
            WINDOW.with(|v| {
                let _ = v.set(window);
            });
            // SAFETY: the main run loop retains the timer and its view. The
            // selected method takes one NSTimer parameter and returns void.
            unsafe {
                let _ = NSTimer::scheduledTimerWithTimeInterval_target_selector_userInfo_repeats(
                    1. / 30.,
                    &view,
                    sel!(advance:),
                    None,
                    true,
                );
            }
            tapirun_pattern::sync_clock();
        }
    }
);
pub fn start() -> ! {
    let main = MainThreadMarker::new().unwrap();
    let delegate = NSString::from_class(Delegate::class());
    UIApplication::main(None, Some(&delegate), main)
}
