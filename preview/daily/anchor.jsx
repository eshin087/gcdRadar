// Adapter for the site's Next.js wordmark in the standalone build.
export default function Anchor(props){
  return <a {...props} onClick={()=>window.scrollTo(0,0)}/>;
}
