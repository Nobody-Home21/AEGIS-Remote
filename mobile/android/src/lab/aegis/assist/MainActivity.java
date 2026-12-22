package lab.aegis.assist;

import android.app.*;
import android.content.*;
import android.graphics.*;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.*;
import android.print.PrintManager;
import android.security.KeyChain;
import android.text.InputType;
import android.view.*;
import android.webkit.*;
import android.widget.*;
import java.io.ByteArrayInputStream;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;

/** Keeps mTLS decisions in Android KeyChain. No JS bridge or accessibility service. */
public final class MainActivity extends Activity {
    private final ExecutorService keys=Executors.newSingleThreadExecutor();
    private static final int NAVY=0xff102443, BLUE=0xff185bdd, PAPER=0xfff3f6fb;
    private WebView web;
    private Hub active;
    private LinearLayout root;
    private ValueCallback<Uri[]> picker;
    private TextView status;
    private boolean printing;
    private int dp(int d){return Math.round(d*getResources().getDisplayMetrics().density);}
    private TextView text(String s,int size,int color,boolean bold){
        TextView t=new TextView(this);
        t.setText(s);t.setTextSize(size);t.setTextColor(color);
        t.setTypeface(Typeface.DEFAULT,bold?Typeface.BOLD:Typeface.NORMAL);
        t.setPadding(0,dp(6),0,dp(8));return t;
    }
    private Button action(String name,int color,View.OnClickListener cmd){
        Button b=new Button(this);b.setAllCaps(false);b.setText(name);b.setTextColor(Color.WHITE);
        b.setTextSize(15);b.setOnClickListener(cmd);b.setMinimumHeight(dp(48));
        GradientDrawable bg=new GradientDrawable();bg.setCornerRadius(dp(12));bg.setColor(color);
        b.setBackground(bg);return b;
    }
    private SharedPreferences prefs(){return getSharedPreferences("hubs",MODE_PRIVATE);}
    @Override protected void onCreate(Bundle saved){
        super.onCreate(saved);
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,WindowManager.LayoutParams.FLAG_SECURE);
        root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);
        root.setOnApplyWindowInsetsListener((v,i)->{
            v.setPadding(i.getSystemWindowInsetLeft(),i.getSystemWindowInsetTop(),i.getSystemWindowInsetRight(),i.getSystemWindowInsetBottom());
            return i;
        });
        setContentView(root);
        home("");
    }
    private void home(String alert){
        disconnect();
        root.removeAllViews();root.setBackgroundColor(NAVY);
        ScrollView scroll=new ScrollView(this);scroll.setFillViewport(true);scroll.setBackgroundColor(PAPER);
        root.addView(scroll,new LinearLayout.LayoutParams(-1,-1));
        LinearLayout box=new LinearLayout(this);box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(24),dp(28),dp(24),dp(32));scroll.addView(box);
        ImageView icon=new ImageView(this);icon.setImageResource(getApplicationInfo().icon);
        box.addView(icon,dp(54),dp(54));
        box.addView(text("AEGIS    /    ASSIST",13,BLUE,true));
        box.addView(text("Connect to your hub",27,NAVY,true));
        box.addView(text("Use the private address from your support team. Select your enrolled identity when Android asks.",16,0xff516786,false));
        box.addView(text("HTTPS address",14,NAVY,true));
        EditText url=new EditText(this);
        url.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_URI);
        url.setHint("https://assist.example.test:8443");
        url.setSingleLine(true);url.setText(prefs().getString("hub",""));url.setTextSize(16);box.addView(url);
        CheckBox remember=new CheckBox(this);remember.setText("Remember this hub on this device");
        remember.setChecked(prefs().contains("hub"));box.addView(remember);
        status=text(alert,14,0xffa92641,false);box.addView(status);
        for(int i=0;i<2;i++){
            final boolean external=(i==1);
            Button b=action(external?"Use system browser":"Open workspace",external?NAVY:BLUE,v->{
                try{
                    Hub hub=new Hub(url.getText().toString());
                    if(remember.isChecked())prefs().edit().putString("hub",hub.url).apply();else prefs().edit().clear().apply();
                    if(external)startActivity(new Intent(Intent.ACTION_VIEW,Uri.parse(hub.url)));
                    else connect(hub);
                }catch(IllegalArgumentException e){status.setText("Enter an HTTPS hub and optional port. Remove any extra path, credentials or query.");}
                catch(ActivityNotFoundException e){status.setText("No browser available.");}
            });
            LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,dp(52));lp.bottomMargin=dp(10);box.addView(b,lp);
        }
        box.addView(text("Choose the system browser before pairing for downloads, calls and file sharing. Use the in-app client for viewing, touch input, chat and print review.",14,0xff516786,false));
        Button clear=new Button(this);clear.setText("Forget hub and clear web data");clear.setAllCaps(false);
        clear.setOnClickListener(v->{prefs().edit().clear().apply();url.setText("");remember.setChecked(false);
            WebStorage.getInstance().deleteAllData();WebView.clearClientCertPreferences(null);
            CookieManager.getInstance().removeAllCookies(null);status.setText("Hub and local browser data cleared.");});
        box.addView(clear);
        box.addView(text("M61  ·  Internal evaluation",12,0xff516786,true));
    }
    private void connect(Hub hub){
        root.removeAllViews();active=hub;
        LinearLayout row=new LinearLayout(this);row.setGravity(Gravity.CENTER_VERTICAL);row.setPadding(dp(8),dp(4),dp(8),dp(4));
        row.addView(action("Close",NAVY,v->askLeave()));
        TextView title=text(hub.host,14,Color.WHITE,true);title.setGravity(Gravity.CENTER);title.setSingleLine();
        row.addView(title,new LinearLayout.LayoutParams(0,-2,1));
        row.addView(action("Print",NAVY,v->printPreview()));root.addView(row);
        WebView view=web=new WebView(this);root.addView(view,new LinearLayout.LayoutParams(-1,0,1));
        WebSettings settings=view.getSettings();
        settings.setJavaScriptEnabled(true);settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);settings.setAllowContentAccess(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
        settings.setJavaScriptCanOpenWindowsAutomatically(false);
        settings.setUserAgentString(settings.getUserAgentString()+" AEGISAndroid/61");
        view.setWebViewClient(new WebViewClient(){
            @Override public boolean shouldOverrideUrlLoading(WebView v,WebResourceRequest req){
                return !hub.permits(req.getUrl().toString());
            }
            @Override public WebResourceResponse shouldInterceptRequest(WebView v,WebResourceRequest req){
                String s=req.getUrl().toString();
                if(hub.permits(s)||s.startsWith("blob:"+hub.url.replace("/assist/","/")))return null;
                return new WebResourceResponse("text/plain","UTF-8",new ByteArrayInputStream(new byte[0]));
            }
            @Override public void onReceivedClientCertRequest(WebView v, ClientCertRequest req){
                if(v!=web||!hub.host.equalsIgnoreCase(req.getHost())||hub.port!=req.getPort()){req.cancel();return;}
                KeyChain.choosePrivateKeyAlias(MainActivity.this,alias->{
                    if(alias==null||keys.isShutdown()){runOnUiThread(req::ignore);return;}
                    keys.execute(()->{
                        try {
                            PrivateKey key=KeyChain.getPrivateKey(MainActivity.this,alias);
                            X509Certificate[] cert=KeyChain.getCertificateChain(MainActivity.this,alias);
                            runOnUiThread(()->{
                                if(v==web&&key!=null&&cert!=null&&cert.length>0)req.proceed(key,cert);
                                else req.ignore();
                            });
                        }catch(Exception error){runOnUiThread(req::ignore);}
                    });
                },req.getKeyTypes(),req.getPrincipals(),hub.host,hub.port,null);
            }
            @Override public void onReceivedError(WebView v,WebResourceRequest req,WebResourceError err){
                if(v==web&&req.isForMainFrame())v.post(()->{if(v==web)home("Connection failed. Verify the address, trusted CA, client certificate and network.");});
            }
            @Override public void onReceivedHttpError(WebView v,WebResourceRequest req,WebResourceResponse res){
                if(v==web&&req.isForMainFrame())v.post(()->{if(v==web)home("This hub refused the connection. Check enrollment and access.");});
            }
        });
        view.setWebChromeClient(new WebChromeClient(){
            @Override public boolean onShowFileChooser(WebView v,ValueCallback<Uri[]> result,FileChooserParams params){
                if(v!=web||picker!=null||!hub.permits(v.getUrl()))return false;
                picker=result;
                try{
                    Intent intent=new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE);
                    startActivityForResult(intent,61);
                }catch(ActivityNotFoundException e){picker=null;result.onReceiveValue(null);}
                return true;
            }
        });
        view.setDownloadListener((url,agent,content,mime,size)->toast("Use the system browser for file downloads."));
        view.loadUrl(hub.url);
    }
    @Override protected void onActivityResult(int code,int result,Intent data){
        super.onActivityResult(code,result,data);
        if(code!=61||picker==null)return;
        ValueCallback<Uri[]> callback=picker;picker=null;
        Uri uri=result==RESULT_OK&&data!=null?data.getData():null;
        callback.onReceiveValue(uri!=null&&"content".equals(uri.getScheme())?new Uri[]{uri}:null);
    }
    private void toast(String message){Toast.makeText(this,message,Toast.LENGTH_LONG).show();}
    private void printPreview(){
        WebView view=web;
        if(view==null||printing)return;
        view.evaluateJavascript("(()=>{if(!document.getElementById('printDialog')?.open)return false;document.body.classList.add('printing');return true})()",result->{
            if(view!=web)return;
            if(!"true".equals(result)){toast("Open an approved print preview first.");return;}
            printing=true;
            ((PrintManager)getSystemService(PRINT_SERVICE)).print("AEGIS preview",view.createPrintDocumentAdapter("AEGIS preview"),null);
        });
    }
    @Override protected void onResume(){super.onResume();if(printing&&web!=null){
        web.evaluateJavascript("document.body.classList.remove('printing')",null);printing=false;}}
    @Override public void onBackPressed(){if(web!=null)askLeave();else super.onBackPressed();}
    private void askLeave(){
        new AlertDialog.Builder(this).setTitle("Close the workspace?").setMessage("Any active session will end.")
            .setNegativeButton("Stay",null).setPositiveButton("Close",(d,w)->home("")).show();
    }
    private void disconnect(){
        if(picker!=null){picker.onReceiveValue(null);picker=null;}
        if(web!=null){WebView old=web;web=null;old.stopLoading();root.removeView(old);old.destroy();
            WebView.clearClientCertPreferences(null);}
        active=null;printing=false;
    }
    @Override protected void onDestroy(){disconnect();keys.shutdownNow();super.onDestroy();}
}
